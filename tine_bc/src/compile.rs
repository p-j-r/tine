use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use tine_check::hir::{
    BuiltinVariantKind, CaptureMode, CheckedBlock, CheckedConst, CheckedEnum, CheckedExpr,
    CheckedExprKind, CheckedFn, CheckedFormatArg, CheckedFormatTemplate, CheckedLetStmt,
    CheckedLit, CheckedMatchArm, CheckedParam, CheckedPat, CheckedPatKind, CheckedProgram,
    CheckedStmt, CheckedStruct, CheckedStructKind, CheckedTy, ClosureId, ClosureKind,
    FormatMacroKind, FormatMode, FormatSegment, FormatSpec, IndexKind, IterKind,
    MethodReceiverKind, MethodTarget, PanicKind, StructId, TryKind, UnsizeKind, VarId,
};
use tine_syntax::Span;
use tine_syntax::ast::{BinOp, UnaryOp};

use crate::isa::{CapStructKind, FnIdx, Op, Reg, ScalarTy, UnsizeRefKind};
use crate::module::{
    BcConst, BcEnumDesc, BcFunction, BcModule, BcStructDesc, BcTraitDesc, BcTraitMethodSig,
    BcVariantDesc, BcVtable, FORMAT_VERSION,
};

type PendingCleanups = Vec<(Vec<u32>, Vec<(Reg, Span)>)>;
type PreparedCaptures = (Vec<(Reg, CaptureMode)>, Vec<Reg>);

/// Error produced when compiling a [`CheckedProgram`] into a [`BcModule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileError {
    pub message: String,
    pub span: Span,
}

impl CompileError {
    pub fn new(message: impl Into<String>, span: Span) -> Self {
        Self {
            message: message.into(),
            span,
        }
    }
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "compile error at {}: {}", self.span, self.message)
    }
}

impl std::error::Error for CompileError {}

/// Compiles a monomorphized, type-checked, borrow-checked [`CheckedProgram`] into a [`BcModule`].
pub fn compile_program(checked: &CheckedProgram) -> Result<BcModule, CompileError> {
    let mut compiler = ProgramCompiler::new(checked);
    compiler.compile()
}

struct ProgramCompiler<'a> {
    checked: &'a CheckedProgram,
    strings: Vec<String>,
    string_map: BTreeMap<String, u32>,
    bytes_pool: Vec<Vec<u8>>,
    bytes_map: BTreeMap<Vec<u8>, u32>,
    functions: Vec<BcFunction>,
    consts: Vec<BcConst>,
    builtin_wrappers: BTreeMap<(String, Vec<CheckedTy>, Vec<CheckedTy>, CheckedTy), FnIdx>,
    async_closure_wrappers: BTreeMap<ClosureId, FnIdx>,
    join_thunks: [Option<FnIdx>; 2],
    struct_needs_drop: Vec<bool>,
    enum_needs_drop: Vec<bool>,
    closure_needs_drop: Vec<bool>,
}

impl<'a> ProgramCompiler<'a> {
    fn new(checked: &'a CheckedProgram) -> Self {
        let mut struct_needs_drop = vec![false; checked.structs.len()];
        let mut enum_needs_drop = vec![false; checked.enums.len()];
        let mut closure_needs_drop = vec![false; checked.closures.len()];
        loop {
            let mut changed = false;
            for (idx, s) in checked.structs.iter().enumerate() {
                if !struct_needs_drop[idx] {
                    let has_drop = match &s.kind {
                        CheckedStructKind::Named(fs) => fs.iter().any(|f| {
                            ty_needs_drop_with_tables(
                                &f.ty,
                                &struct_needs_drop,
                                &enum_needs_drop,
                                &closure_needs_drop,
                            )
                        }),
                        CheckedStructKind::Tuple(ts) => ts.iter().any(|t| {
                            ty_needs_drop_with_tables(
                                t,
                                &struct_needs_drop,
                                &enum_needs_drop,
                                &closure_needs_drop,
                            )
                        }),
                        CheckedStructKind::Unit => false,
                    };
                    if has_drop {
                        struct_needs_drop[idx] = true;
                        changed = true;
                    }
                }
            }
            for (idx, e) in checked.enums.iter().enumerate() {
                if !enum_needs_drop[idx] {
                    let has_drop = e.variants.iter().any(|v| match &v.kind {
                        CheckedStructKind::Named(fs) => fs.iter().any(|f| {
                            ty_needs_drop_with_tables(
                                &f.ty,
                                &struct_needs_drop,
                                &enum_needs_drop,
                                &closure_needs_drop,
                            )
                        }),
                        CheckedStructKind::Tuple(ts) => ts.iter().any(|t| {
                            ty_needs_drop_with_tables(
                                t,
                                &struct_needs_drop,
                                &enum_needs_drop,
                                &closure_needs_drop,
                            )
                        }),
                        CheckedStructKind::Unit => false,
                    });
                    if has_drop {
                        enum_needs_drop[idx] = true;
                        changed = true;
                    }
                }
            }
            for (idx, c) in checked.closures.iter().enumerate() {
                if !closure_needs_drop[idx] {
                    let has_drop = c.captures.iter().any(|cap| {
                        cap.mode == CaptureMode::ByValue
                            && ty_needs_drop_with_tables(
                                &cap.ty,
                                &struct_needs_drop,
                                &enum_needs_drop,
                                &closure_needs_drop,
                            )
                    });
                    if has_drop {
                        closure_needs_drop[idx] = true;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        Self {
            checked,
            strings: Vec::new(),
            string_map: BTreeMap::new(),
            bytes_pool: Vec::new(),
            bytes_map: BTreeMap::new(),
            functions: Vec::new(),
            consts: Vec::new(),
            builtin_wrappers: BTreeMap::new(),
            async_closure_wrappers: BTreeMap::new(),
            join_thunks: [None, None],
            struct_needs_drop,
            enum_needs_drop,
            closure_needs_drop,
        }
    }

    fn ty_needs_drop(&self, ty: &CheckedTy) -> bool {
        ty_needs_drop_with_tables(
            ty,
            &self.struct_needs_drop,
            &self.enum_needs_drop,
            &self.closure_needs_drop,
        )
    }

    fn closure_fn_idx(&self, cid: ClosureId) -> FnIdx {
        (self.checked.functions.len() + cid.0) as FnIdx
    }

    fn const_init_fn_idx(&self, const_idx: usize) -> FnIdx {
        (self.checked.functions.len() + self.checked.closures.len() + const_idx) as FnIdx
    }

    fn intern_string(&mut self, s: &str) -> u32 {
        if let Some(&idx) = self.string_map.get(s) {
            return idx;
        }
        let idx = self.strings.len() as u32;
        self.strings.push(s.to_owned());
        self.string_map.insert(s.to_owned(), idx);
        idx
    }

    fn intern_bytes(&mut self, bs: &[u8]) -> u32 {
        if let Some(&idx) = self.bytes_map.get(bs) {
            return idx;
        }
        let idx = self.bytes_pool.len() as u32;
        self.bytes_pool.push(bs.to_vec());
        self.bytes_map.insert(bs.to_vec(), idx);
        idx
    }

    fn get_or_create_async_closure_wrapper(
        &mut self,
        cid: ClosureId,
        span: Span,
    ) -> Result<FnIdx, CompileError> {
        if let Some(&idx) = self.async_closure_wrappers.get(&cid) {
            return Ok(idx);
        }
        let cl = self.checked.closures[cid.0].clone();
        let body_fn_idx = self.closure_fn_idx(cid);
        let wrapper_idx = self.functions.len() as FnIdx;
        let param_tys: Vec<CheckedTy> = cl.params.iter().map(|p| p.ty.clone()).collect();
        let ret_ty = CheckedTy::Future(Box::new(cl.ret_ty.clone()));
        let cap_count = u16::try_from(cl.captures.len())
            .map_err(|_| CompileError::new("too many closure captures", span))?;
        let param_count = u16::try_from(cl.params.len())
            .map_err(|_| CompileError::new("too many closure parameters", span))?;

        self.functions.push(BcFunction {
            id: wrapper_idx,
            name: format!("__async_closure_wrap_{}", cid.0),
            is_closure: true,
            is_async: false,
            param_count,
            capture_count: cap_count,
            reg_count: 0,
            param_tys: param_tys.clone(),
            ret_ty: ret_ty.clone(),
            callees: Vec::new(),
            source_span: span,
            code: Vec::new(),
            spans: Vec::new(),
        });
        self.async_closure_wrappers.insert(cid, wrapper_idx);

        let mut fc = FnCompiler::new(self, span);
        let mut cap_specs = Vec::with_capacity(cl.captures.len());
        let mut clear_regs = Vec::new();
        for cap in &cl.captures {
            let r = fc.alloc_reg()?;
            if cap.mode == CaptureMode::ByValue && fc.ty_needs_drop(&cap.ty) {
                let moved = fc.alloc_reg()?;
                fc.emit(Op::Move { dst: moved, src: r }, span);
                cap_specs.push((moved, cap.mode));
                clear_regs.push(moved);
            } else {
                cap_specs.push((r, cap.mode));
            }
        }
        let mut arg_regs = Vec::with_capacity(cl.params.len());
        for _ in &cl.params {
            arg_regs.push(fc.alloc_reg()?);
        }
        let dst = fc.alloc_reg()?;
        fc.emit(
            Op::MakeFuture {
                dst,
                fn_idx: body_fn_idx,
                captures: cap_specs,
                args: arg_regs,
            },
            span,
        );
        for r in clear_regs {
            fc.emit(Op::LoadUnit { dst: r }, span);
        }
        fc.emit(Op::Return(dst), span);
        let built = fc.finish(
            wrapper_idx,
            format!("__async_closure_wrap_{}", cid.0),
            true,
            false,
            param_count,
            cap_count,
            param_tys,
            ret_ty,
        )?;
        self.functions[wrapper_idx as usize] = built;
        Ok(wrapper_idx)
    }

    fn get_or_create_join_thunk(&mut self, is_any: bool, span: Span) -> Result<FnIdx, CompileError> {
        let slot = usize::from(is_any);
        if let Some(idx) = self.join_thunks[slot] {
            return Ok(idx);
        }
        let fn_idx = self.functions.len() as FnIdx;
        let name = if is_any {
            "__join_any_thunk".to_owned()
        } else {
            "__join_all_thunk".to_owned()
        };
        let param_tys = vec![CheckedTy::Vec(Box::new(CheckedTy::Future(Box::new(CheckedTy::Unit))))];
        self.functions.push(BcFunction {
            id: fn_idx,
            name: name.clone(),
            is_closure: false,
            is_async: true,
            param_count: 1,
            capture_count: 0,
            reg_count: 2,
            param_tys: param_tys.clone(),
            ret_ty: CheckedTy::Unit,
            callees: Vec::new(),
            source_span: span,
            code: vec![
                Op::JoinFutures {
                    dst: 1,
                    items: 0,
                    is_any,
                },
                Op::Return(1),
            ],
            spans: vec![span, span],
        });
        self.join_thunks[slot] = Some(fn_idx);
        Ok(fn_idx)
    }

    fn get_or_create_builtin_wrapper(
        &mut self,
        path: &str,
        type_args: &[CheckedTy],
        param_tys: &[CheckedTy],
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<FnIdx, CompileError> {
        let key = (
            path.to_owned(),
            type_args.to_vec(),
            param_tys.to_vec(),
            ret_ty.clone(),
        );
        if let Some(&idx) = self.builtin_wrappers.get(&key) {
            return Ok(idx);
        }

        let fn_idx = self.functions.len() as FnIdx;
        // Reserve slot first so recursive/nested references stay consistent.
        self.functions.push(BcFunction {
            id: fn_idx,
            name: format!("__builtin_wrap::{path}"),
            is_closure: false,
            is_async: path.starts_with("tine_std::cx::"),
            param_count: param_tys.len() as u16,
            capture_count: 0,
            reg_count: 0,
            param_tys: param_tys.to_vec(),
            ret_ty: ret_ty.clone(),
            callees: Vec::new(),
            source_span: span,
            code: Vec::new(),
            spans: Vec::new(),
        });
        self.builtin_wrappers.insert(key, fn_idx);

        let mut fc = FnCompiler::new(self, span);
        let mut arg_regs = Vec::with_capacity(param_tys.len());
        for _ in param_tys {
            arg_regs.push(fc.alloc_reg()?);
        }
        let dst = fc.alloc_reg()?;
        fc.compile_builtin_call_regs(dst, path, type_args, &arg_regs, param_tys, ret_ty, span)?;
        fc.emit(Op::Return(dst), span);
        let built = fc.finish(
            fn_idx,
            format!("__builtin_wrap::{path}"),
            false,
            path.starts_with("tine_std::cx::"),
            param_tys.len() as u16,
            0,
            param_tys.to_vec(),
            ret_ty.clone(),
        )?;
        self.functions[fn_idx as usize] = built;
        Ok(fn_idx)
    }

    fn compile(&mut self) -> Result<BcModule, CompileError> {
        let structs = self.checked.structs.iter().map(lower_struct_desc).collect();
        let enums = self.checked.enums.iter().map(lower_enum_desc).collect();
        let traits = self.checked.traits.iter().map(lower_trait_desc).collect();
        let vtables = self.checked.vtables.iter().map(lower_vtable).collect();

        // Pre-allocate function slots in deterministic order:
        // [0..fns) = CheckedFn, [fns..fns+closures) = CheckedClosure, [fns+closures..+consts) = const init fns.
        let total_fixed = self.checked.functions.len()
            + self.checked.closures.len()
            + self.checked.consts.len();
        self.functions.reserve(total_fixed);
        for i in 0..total_fixed {
            self.functions.push(BcFunction {
                id: i as FnIdx,
                name: String::new(),
                is_closure: false,
                is_async: false,
                param_count: 0,
                capture_count: 0,
                reg_count: 0,
                param_tys: Vec::new(),
                ret_ty: CheckedTy::Unit,
                callees: Vec::new(),
                source_span: Span::dummy(),
                code: Vec::new(),
                spans: Vec::new(),
            });
        }

        // Compile all functions
        for (idx, f) in self.checked.functions.iter().enumerate() {
            let compiled = self.compile_checked_fn(idx as FnIdx, f)?;
            self.functions[idx] = compiled;
        }

        // Compile all lifted closures
        for (idx, cl) in self.checked.closures.iter().enumerate() {
            let fn_idx = self.closure_fn_idx(ClosureId(idx));
            let compiled = self.compile_checked_closure(fn_idx, cl)?;
            self.functions[fn_idx as usize] = compiled;
        }

        // Compile all const initializers
        for (idx, c) in self.checked.consts.iter().enumerate() {
            let init_fn = self.const_init_fn_idx(idx);
            let compiled = self.compile_const_init(init_fn, c)?;
            self.functions[init_fn as usize] = compiled;
            self.consts.push(BcConst {
                name: c.name.clone(),
                ty: c.ty.clone(),
                init_fn,
            });
        }

        Ok(BcModule {
            format_version: FORMAT_VERSION,
            entry_fn: self.checked.entry_fn.map(|id| id.0 as FnIdx),
            structs,
            enums,
            traits,
            vtables,
            functions: std::mem::take(&mut self.functions),
            consts: std::mem::take(&mut self.consts),
            strings: std::mem::take(&mut self.strings),
            bytes_pool: std::mem::take(&mut self.bytes_pool),
        })
    }

    fn compile_checked_fn(&mut self, fn_idx: FnIdx, f: &CheckedFn) -> Result<BcFunction, CompileError> {
        let mut fc = FnCompiler::new(self, f.span);
        let param_count = u16::try_from(f.params.len())
            .map_err(|_| CompileError::new("too many function parameters", f.span))?;

        fc.push_drop_scope();
        let mut param_tys = Vec::with_capacity(f.params.len());
        let mut param_regs = Vec::with_capacity(f.params.len());
        for p in &f.params {
            let r = fc.alloc_reg()?;
            fc.var_regs.insert(p.var_id, r);
            fc.local_tys.insert(p.var_id, p.ty.clone());
            param_tys.push(p.ty.clone());
            param_regs.push(r);
        }
        for l in &f.locals {
            fc.local_tys.entry(l.id).or_insert_with(|| l.ty.clone());
            fc.ensure_var_reg(l.id)?;
        }
        for (p, &preg) in f.params.iter().zip(param_regs.iter()) {
            fc.bind_param_pat(p, preg)?;
        }

        let res_reg = fc.compile_block(&f.body)?;
        fc.pop_drop_scope(f.body.span);
        fc.emit(Op::Return(res_reg), f.body.span);

        fc.finish(
            fn_idx,
            f.name.clone(),
            false,
            f.is_async,
            param_count,
            0,
            param_tys,
            f.ret_ty.clone(),
        )
    }

    fn compile_checked_closure(
        &mut self,
        fn_idx: FnIdx,
        cl: &tine_check::hir::CheckedClosure,
    ) -> Result<BcFunction, CompileError> {
        let mut fc = FnCompiler::new(self, cl.span);
        let capture_count = u16::try_from(cl.captures.len())
            .map_err(|_| CompileError::new("too many closure captures", cl.span))?;
        let param_count = u16::try_from(cl.params.len())
            .map_err(|_| CompileError::new("too many closure parameters", cl.span))?;

        fc.push_drop_scope();
        for cap in &cl.captures {
            let r = fc.alloc_reg()?;
            fc.var_regs.insert(cap.inner_var, r);
            fc.local_tys.insert(cap.inner_var, cap.ty.clone());
            if cl.is_async && cap.mode == CaptureMode::ByValue {
                fc.register_drop_local(r, &cap.ty);
            }
        }
        let mut param_tys = Vec::with_capacity(cl.params.len());
        let mut param_regs = Vec::with_capacity(cl.params.len());
        for p in &cl.params {
            let r = fc.alloc_reg()?;
            fc.var_regs.insert(p.var_id, r);
            fc.local_tys.insert(p.var_id, p.ty.clone());
            param_tys.push(p.ty.clone());
            param_regs.push(r);
        }
        for l in &cl.locals {
            fc.local_tys.entry(l.id).or_insert_with(|| l.ty.clone());
            fc.ensure_var_reg(l.id)?;
        }
        for (p, &preg) in cl.params.iter().zip(param_regs.iter()) {
            fc.bind_param_pat(p, preg)?;
        }

        fc.push_temp_frame();
        let res_reg = fc.compile_expr(&cl.body)?;
        fc.unmark_temp_drop(res_reg);
        fc.emit_temp_drops_for_top_frame();
        fc.pop_drop_scope(cl.body.span);
        fc.emit(Op::Return(res_reg), cl.body.span);

        fc.finish(
            fn_idx,
            format!("__closure_{}", cl.id.0),
            true,
            cl.is_async,
            param_count,
            capture_count,
            param_tys,
            cl.ret_ty.clone(),
        )
    }

    fn compile_const_init(
        &mut self,
        fn_idx: FnIdx,
        c: &CheckedConst,
    ) -> Result<BcFunction, CompileError> {
        let mut fc = FnCompiler::new(self, c.span);
        let res_reg = fc.compile_expr(&c.value)?;
        fc.emit(Op::Return(res_reg), c.value.span);
        fc.finish(
            fn_idx,
            format!("__const_init::{}", c.name),
            false,
            false,
            0,
            0,
            Vec::new(),
            c.ty.clone(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TargetKind {
    Loop,
    Block,
}

struct ControlTarget {
    label: Option<String>,
    kind: TargetKind,
    break_dst: Option<Reg>,
    break_patches: Vec<u32>,
    continue_target: Option<u32>,
    continue_patches: Vec<u32>,
    drop_scope_depth: usize,
    temp_frame_depth: usize,
}

#[derive(Clone, Copy)]
enum MoveOrigin {
    RootVar(Reg),
    RootTemp(Reg),
    ContainerSlot {
        base: Reg,
        field_idx: u32,
        dyn_idx: Option<Reg>,
    },
}

struct PatBinding {
    var_id: VarId,
    bound_reg: Reg,
    origin: Option<MoveOrigin>,
    binding_ty: CheckedTy,
    guard_flag: Option<Reg>,
}

enum Scrutinee<'t> {
    /// `reg` holds a value of `ty` (which may itself be a `CheckedTy::Ref` not yet peeled).
    Direct {
        reg: Reg,
        ty: &'t CheckedTy,
        origin: Option<MoveOrigin>,
    },
    /// `reg` holds a `Value::Ref` pointing to `inner_ty` after peeling one `&`/`&mut` layer
    /// (via `Pat::Ref`, match ergonomics, or taking `RefLocal` for `ref` bindings).
    PeeledPlace {
        reg: Reg,
        is_mut: bool,
        inner_ty: &'t CheckedTy,
        owned: bool,
        origin: Option<MoveOrigin>,
    },
}

struct FnCompiler<'a, 'b> {
    prog: &'a mut ProgramCompiler<'b>,
    fn_span: Span,
    next_reg: usize,
    var_regs: BTreeMap<VarId, Reg>,
    local_tys: BTreeMap<VarId, CheckedTy>,
    code: Vec<Op>,
    spans: Vec<Span>,
    callees: BTreeSet<FnIdx>,
    control_stack: Vec<ControlTarget>,
    drop_scopes: Vec<Vec<Reg>>,
    stmt_temp_drops: Vec<Vec<(Reg, Span)>>,
}

impl<'a, 'b> FnCompiler<'a, 'b> {
    fn new(prog: &'a mut ProgramCompiler<'b>, fn_span: Span) -> Self {
        Self {
            prog,
            fn_span,
            next_reg: 0,
            var_regs: BTreeMap::new(),
            local_tys: BTreeMap::new(),
            code: Vec::new(),
            spans: Vec::new(),
            callees: BTreeSet::new(),
            control_stack: Vec::new(),
            drop_scopes: Vec::new(),
            stmt_temp_drops: Vec::new(),
        }
    }

    fn ty_needs_drop(&self, ty: &CheckedTy) -> bool {
        self.prog.ty_needs_drop(ty)
    }

    fn push_drop_scope(&mut self) {
        self.drop_scopes.push(Vec::new());
    }

    fn pop_drop_scope(&mut self, span: Span) {
        if let Some(scope) = self.drop_scopes.pop() {
            for &reg in scope.iter().rev() {
                self.emit(Op::DropVal { src: reg }, span);
            }
        }
    }

    fn register_drop_local(&mut self, reg: Reg, ty: &CheckedTy) {
        if self.ty_needs_drop(ty)
            && let Some(scope) = self.drop_scopes.last_mut()
            && !scope.contains(&reg)
        {
            scope.push(reg);
        }
    }

    fn push_temp_frame(&mut self) {
        self.stmt_temp_drops.push(Vec::new());
    }

    fn record_temp_drop(&mut self, reg: Reg, ty: &CheckedTy, span: Span) {
        if self.ty_needs_drop(ty)
            && let Some(frame) = self.stmt_temp_drops.last_mut()
            && !frame.iter().any(|(r, _)| *r == reg)
        {
            frame.push((reg, span));
        }
    }

    fn unmark_temp_drop(&mut self, reg: Reg) {
        for frame in self.stmt_temp_drops.iter_mut().rev() {
            if let Some(pos) = frame.iter().rposition(|(r, _)| *r == reg) {
                frame.remove(pos);
                return;
            }
        }
    }

    fn emit_temp_drops_for_top_frame(&mut self) {
        if let Some(frame) = self.stmt_temp_drops.pop() {
            for &(reg, span) in frame.iter().rev() {
                self.emit(Op::DropVal { src: reg }, span);
            }
        }
    }

    fn emit_drops_from_depth(
        &mut self,
        drop_scope_depth: usize,
        temp_frame_depth: usize,
        except_reg: Option<Reg>,
        span: Span,
    ) {
        let frames: Vec<(Reg, Span)> = self
            .stmt_temp_drops
            .iter()
            .skip(temp_frame_depth)
            .rev()
            .flat_map(|f| f.iter().rev().copied())
            .collect();
        for (reg, tspan) in frames {
            if Some(reg) != except_reg {
                self.emit(Op::DropVal { src: reg }, tspan);
            }
        }
        let scopes: Vec<Vec<Reg>> = self
            .drop_scopes
            .iter()
            .skip(drop_scope_depth)
            .rev()
            .cloned()
            .collect();
        for scope in scopes {
            for &reg in scope.iter().rev() {
                if Some(reg) != except_reg {
                    self.emit(Op::DropVal { src: reg }, span);
                }
            }
        }
    }

    fn emit_clear_move_origins(&mut self, origins: &[MoveOrigin], span: Span) {
        for origin in origins {
            match origin {
                MoveOrigin::RootVar(r) => {
                    self.emit(Op::LoadUnit { dst: *r }, span);
                }
                MoveOrigin::RootTemp(r) => {
                    self.emit(Op::LoadUnit { dst: *r }, span);
                }
                MoveOrigin::ContainerSlot {
                    base,
                    field_idx,
                    dyn_idx,
                } => {
                    self.emit(
                        Op::ClearMoved {
                            base: *base,
                            field_idx: *field_idx,
                            dyn_idx: *dyn_idx,
                        },
                        span,
                    );
                }
            }
        }
    }

    fn alloc_reg(&mut self) -> Result<Reg, CompileError> {
        let r = u16::try_from(self.next_reg).map_err(|_| {
            CompileError::new("register count exceeds u16::MAX", self.fn_span)
        })?;
        self.next_reg += 1;
        Ok(r)
    }

    fn ensure_var_reg(&mut self, vid: VarId) -> Result<Reg, CompileError> {
        if let Some(&r) = self.var_regs.get(&vid) {
            return Ok(r);
        }
        let r = self.alloc_reg()?;
        self.var_regs.insert(vid, r);
        Ok(r)
    }

    fn current_pc(&self) -> u32 {
        self.code.len() as u32
    }

    fn emit(&mut self, op: Op, span: Span) -> u32 {
        match &op {
            Op::Call { fn_idx, .. }
            | Op::LoadFn { fn_idx, .. }
            | Op::MakeClosure { fn_idx, .. }
            | Op::MakeFuture { fn_idx, .. } => {
                self.callees.insert(*fn_idx);
            }
            _ => {}
        }
        let idx = self.code.len() as u32;
        self.code.push(op);
        self.spans.push(span);
        idx
    }

    fn emit_jump_placeholder(&mut self, span: Span) -> u32 {
        self.emit(Op::Jump(u32::MAX), span)
    }

    fn emit_jump_if_false_placeholder(&mut self, cond: Reg, span: Span) -> u32 {
        self.emit(
            Op::JumpIfFalse {
                cond,
                target: u32::MAX,
            },
            span,
        )
    }

    fn emit_jump_if_true_placeholder(&mut self, cond: Reg, span: Span) -> u32 {
        self.emit(
            Op::JumpIfTrue {
                cond,
                target: u32::MAX,
            },
            span,
        )
    }

    fn emit_iter_next_jump_placeholder(
        &mut self,
        dst_item: Reg,
        iter: Reg,
        span: Span,
    ) -> u32 {
        self.emit(
            Op::IterNextJump {
                dst_item,
                iter,
                empty_target: u32::MAX,
            },
            span,
        )
    }

    fn patch_jump(&mut self, op_idx: u32, target: u32) {
        match &mut self.code[op_idx as usize] {
            Op::Jump(t) => *t = target,
            Op::JumpIfFalse { target: t, .. } => *t = target,
            Op::JumpIfTrue { target: t, .. } => *t = target,
            Op::IterNextJump { empty_target: t, .. } => *t = target,
            _ => unreachable!("attempted to patch non-jump opcode"),
        }
    }

    fn patch_all(&mut self, patches: Vec<u32>, target: u32) {
        for p in patches {
            self.patch_jump(p, target);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        self,
        id: FnIdx,
        name: String,
        is_closure: bool,
        is_async: bool,
        param_count: u16,
        capture_count: u16,
        param_tys: Vec<CheckedTy>,
        ret_ty: CheckedTy,
    ) -> Result<BcFunction, CompileError> {
        let reg_count = u16::try_from(self.next_reg).map_err(|_| {
            CompileError::new("register count exceeds u16::MAX", self.fn_span)
        })?;
        debug_assert_eq!(self.code.len(), self.spans.len());
        Ok(BcFunction {
            id,
            name,
            is_closure,
            is_async,
            param_count,
            capture_count,
            reg_count,
            param_tys,
            ret_ty,
            callees: self.callees.into_iter().collect(),
            source_span: self.fn_span,
            code: self.code,
            spans: self.spans,
        })
    }

    fn is_copy(&self, ty: &CheckedTy) -> bool {
        is_checked_ty_copy(ty, &self.prog.checked.structs, &self.prog.checked.enums)
    }

    fn emit_copy_or_move(&mut self, dst: Reg, src: Reg, ty: &CheckedTy, span: Span) {
        if self.is_copy(ty) {
            self.emit(Op::Copy { dst, src }, span);
        } else {
            self.emit(Op::Move { dst, src }, span);
        }
    }

    fn prepare_closure_captures(
        &mut self,
        caps: &[tine_check::hir::CheckedCapture],
        span: Span,
    ) -> Result<PreparedCaptures, CompileError> {
        let mut out = Vec::with_capacity(caps.len());
        let mut clear_regs = Vec::new();
        for cap in caps {
            let r = self.ensure_var_reg(cap.outer_var)?;
            if cap.mode == CaptureMode::ByValue && self.ty_needs_drop(&cap.ty) {
                let moved = self.alloc_reg()?;
                self.emit(Op::Move { dst: moved, src: r }, span);
                out.push((moved, cap.mode));
                clear_regs.push(moved);
            } else {
                out.push((r, cap.mode));
            }
        }
        Ok((out, clear_regs))
    }

    fn bind_param_pat(&mut self, p: &CheckedParam, param_reg: Reg) -> Result<(), CompileError> {
        if let CheckedPatKind::Binding {
            var_id,
            by_ref: None,
            subpat: None,
            ..
        } = &p.pat.kind
            && *var_id == p.var_id
        {
            self.register_drop_local(param_reg, &p.ty);
            return Ok(());
        }
        let tmp = self.alloc_reg()?;
        self.emit(Op::Move { dst: tmp, src: param_reg }, p.span);
        self.register_drop_local(tmp, &p.ty);
        let scrut = Scrutinee::Direct {
            reg: tmp,
            ty: &p.ty,
            origin: Some(MoveOrigin::RootVar(tmp)),
        };
        let mut fail_patches = Vec::new();
        self.compile_irrefutable_pat(&p.pat, &scrut, &mut fail_patches)?;
        if !fail_patches.is_empty() {
            let ok_lbl = self.emit_jump_placeholder(p.span);
            let fail_pc = self.current_pc();
            self.patch_all(fail_patches, fail_pc);
            self.emit(
                Op::Panic {
                    kind: PanicKind::Unreachable,
                    msg: None,
                },
                p.span,
            );
            let end_pc = self.current_pc();
            self.patch_jump(ok_lbl, end_pc);
        }
        Ok(())
    }

    fn compile_block(&mut self, block: &CheckedBlock) -> Result<Reg, CompileError> {
        self.compile_block_inner(block, false)
    }

    fn compile_block_discard(&mut self, block: &CheckedBlock) -> Result<(), CompileError> {
        let _ = self.compile_block_inner(block, true)?;
        Ok(())
    }

    fn compile_block_inner(
        &mut self,
        block: &CheckedBlock,
        discard: bool,
    ) -> Result<Reg, CompileError> {
        let has_label = block.label.is_some();
        let dst = if discard && !has_label && block.tail_expr.is_none() {
            0
        } else {
            self.alloc_reg()?
        };
        if has_label {
            self.control_stack.push(ControlTarget {
                label: block.label.clone(),
                kind: TargetKind::Block,
                break_dst: Some(dst),
                break_patches: Vec::new(),
                continue_target: None,
                continue_patches: Vec::new(),
                drop_scope_depth: self.drop_scopes.len(),
                temp_frame_depth: self.stmt_temp_drops.len(),
            });
        }
        self.push_drop_scope();

        for stmt in &block.stmts {
            self.push_temp_frame();
            match stmt {
                CheckedStmt::Let(ls) => self.compile_let_stmt(ls)?,
                CheckedStmt::Expr { expr, .. } => {
                    let _ = self.compile_expr(expr)?;
                }
            }
            self.emit_temp_drops_for_top_frame();
        }

        if let Some(tail) = &block.tail_expr {
            self.push_temp_frame();
            let tail_reg = self.compile_expr(tail)?;
            self.unmark_temp_drop(tail_reg);
            self.emit(
                Op::Move {
                    dst,
                    src: tail_reg,
                },
                tail.span,
            );
            self.emit_temp_drops_for_top_frame();
        } else if !discard || has_label {
            self.emit(Op::LoadUnit { dst }, block.span);
        }

        self.pop_drop_scope(block.span);
        if has_label {
            let target = self
                .control_stack
                .pop()
                .expect("control stack balanced");
            let end_pc = self.current_pc();
            self.patch_all(target.break_patches, end_pc);
        }

        Ok(dst)
    }

    fn compile_let_stmt(&mut self, ls: &CheckedLetStmt) -> Result<(), CompileError> {
        let Some(init) = &ls.init else {
            return Ok(());
        };
        if let Some(else_block) = &ls.else_branch {
            let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(init, &ls.pat)?;
            let scrut = make_scrutinee(&scrut_reg, &init.ty, is_peeled, origin);
            let mut fail_patches = Vec::new();
            let mut bindings = Vec::new();
            let canonical = BTreeMap::new();
            self.compile_pat_inner(
                &ls.pat,
                &scrut,
                &canonical,
                &mut fail_patches,
                &mut bindings,
                false,
            )?;
            self.commit_bindings(&bindings, ls.span, true)?;
            let ok_jump = self.emit_jump_placeholder(ls.span);

            let else_pc = self.current_pc();
            self.patch_all(fail_patches, else_pc);
            let _ = self.compile_block(else_block)?;
            self.emit(
                Op::Panic {
                    kind: PanicKind::Unreachable,
                    msg: None,
                },
                else_block.span,
            );

            let end_pc = self.current_pc();
            self.patch_jump(ok_jump, end_pc);
            return Ok(());
        }

        // Fast path for `let x = expr;`
        if let CheckedPatKind::Binding {
            var_id,
            by_ref: None,
            subpat: None,
            ..
        } = &ls.pat.kind
        {
            let var_reg = self.ensure_var_reg(*var_id)?;
            let val_reg = self.compile_expr(init)?;
            self.unmark_temp_drop(val_reg);
            self.emit(
                Op::Assign {
                    dst: var_reg,
                    src: val_reg,
                },
                ls.span,
            );
            let bind_ty = self.local_tys.get(var_id).cloned().unwrap_or_else(|| ls.pat.ty.clone());
            self.register_drop_local(var_reg, &bind_ty);
            return Ok(());
        }

        let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(init, &ls.pat)?;
        let scrut = make_scrutinee(&scrut_reg, &init.ty, is_peeled, origin);
        let mut fail_patches = Vec::new();
        self.compile_irrefutable_pat(&ls.pat, &scrut, &mut fail_patches)?;
        if !fail_patches.is_empty() {
            let ok_jump = self.emit_jump_placeholder(ls.span);
            let fail_pc = self.current_pc();
            self.patch_all(fail_patches, fail_pc);
            self.emit(
                Op::Panic {
                    kind: PanicKind::Unreachable,
                    msg: None,
                },
                ls.span,
            );
            let end_pc = self.current_pc();
            self.patch_jump(ok_jump, end_pc);
        }
        Ok(())
    }

    fn compile_scrutinee_expr(
        &mut self,
        expr: &CheckedExpr,
        pat: &CheckedPat,
    ) -> Result<(Reg, Option<bool>, Option<MoveOrigin>), CompileError> {
        if matches!(expr.ty, CheckedTy::Ref { .. }) {
            if let CheckedPatKind::Binding {
                by_ref: Some(req_mut),
                ..
            } = &pat.kind
            {
                let r = self.compile_place_ref(expr, *req_mut, expr.span)?;
                return Ok((r, Some(*req_mut), None));
            }
            return Ok((self.compile_borrow_expr(expr)?, None, None));
        }
        if let Some(req_mut) = pat_needs_outer_ref(pat) {
            let (r, orig) = self.compile_owned_place_ref(expr, req_mut, expr.span)?;
            return Ok((r, Some(req_mut), orig));
        }
        if let CheckedExprKind::Var(vid) = &expr.kind {
            let var_reg = self.ensure_var_reg(*vid)?;
            let borrow_reg = self.compile_borrow_expr(expr)?;
            Ok((borrow_reg, None, Some(MoveOrigin::RootVar(var_reg))))
        } else {
            let reg = self.compile_expr(expr)?;
            Ok((reg, None, Some(MoveOrigin::RootTemp(reg))))
        }
    }

    fn compile_owned_place_ref(
        &mut self,
        expr: &CheckedExpr,
        is_mut: bool,
        span: Span,
    ) -> Result<(Reg, Option<MoveOrigin>), CompileError> {
        match &expr.kind {
            CheckedExprKind::Var(vid) => {
                let src = self.ensure_var_reg(*vid)?;
                let dst = self.alloc_reg()?;
                self.emit(Op::RefLocal { dst, src, is_mut }, span);
                Ok((dst, Some(MoveOrigin::RootVar(src))))
            }
            CheckedExprKind::Field {
                base,
                field_name,
                field_idx,
            } => {
                let base_reg = self.compile_lvalue_base(base, is_mut, span)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefField {
                        dst,
                        base: base_reg,
                        field_idx: *field_idx,
                        field_name: field_name.clone(),
                        is_mut,
                    },
                    span,
                );
                let origin = if !expr_is_behind_ref(base)
                    && matches!(
                        &base.ty,
                        CheckedTy::Struct(_) | CheckedTy::Tuple(_) | CheckedTy::Box(_)
                    )
                    && let Some(fidx) = *field_idx
                {
                    let clear_base = if matches!(&base.kind, CheckedExprKind::Var(_)) {
                        base_reg
                    } else {
                        let tmp = self.alloc_reg()?;
                        self.emit(
                            Op::DerefRead {
                                dst: tmp,
                                ptr_reg: base_reg,
                            },
                            span,
                        );
                        tmp
                    };
                    Some(MoveOrigin::ContainerSlot {
                        base: clear_base,
                        field_idx: fidx as u32,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok((dst, origin))
            }
            CheckedExprKind::Index { .. } | CheckedExprKind::Unsize { .. } => {
                Ok((self.compile_place_ref(expr, is_mut, span)?, None))
            }
            CheckedExprKind::AutoDeref(inner)
            | CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => {
                let ptr_reg = self.compile_borrow_read(inner)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefDeref {
                        dst,
                        ptr_reg,
                        is_mut,
                    },
                    span,
                );
                let origin = if !expr_is_behind_ref(inner) && matches!(inner.ty, CheckedTy::Box(_))
                {
                    Some(MoveOrigin::ContainerSlot {
                        base: ptr_reg,
                        field_idx: 0,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok((dst, origin))
            }
            _ => {
                let val_reg = self.compile_expr(expr)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefLocal {
                        dst,
                        src: val_reg,
                        is_mut,
                    },
                    span,
                );
                Ok((dst, Some(MoveOrigin::RootTemp(val_reg))))
            }
        }
    }

    /// Evaluates `expr` for a borrowing / non-consuming read (does not invalidate a local `Var`).
    fn compile_borrow_expr(&mut self, expr: &CheckedExpr) -> Result<Reg, CompileError> {
        if let CheckedExprKind::Var(vid) = &expr.kind {
            let src = self.ensure_var_reg(*vid)?;
            let dst = self.alloc_reg()?;
            self.emit(Op::Copy { dst, src }, expr.span);
            return Ok(dst);
        }
        self.compile_expr(expr)
    }

    /// Compiles `expr` into a fresh register holding its value.
    fn compile_expr(&mut self, expr: &CheckedExpr) -> Result<Reg, CompileError> {
        let dst = self.compile_expr_inner(expr)?;
        self.record_temp_drop(dst, &expr.ty, expr.span);
        Ok(dst)
    }

    fn compile_expr_inner(&mut self, expr: &CheckedExpr) -> Result<Reg, CompileError> {
        let span = expr.span;
        match &expr.kind {
            CheckedExprKind::Lit(lit) => self.compile_lit(lit, span),
            CheckedExprKind::Var(vid) => {
                let src = self.ensure_var_reg(*vid)?;
                let dst = self.alloc_reg()?;
                self.emit_copy_or_move(dst, src, &expr.ty, span);
                Ok(dst)
            }
            CheckedExprKind::Const(cid) => {
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::LoadConst {
                        dst,
                        const_idx: cid.0 as u32,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::FnRef(fid) => {
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::LoadFn {
                        dst,
                        fn_idx: fid.0 as FnIdx,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::BuiltinFnRef { path, type_args } => {
                let (param_tys, ret_ty) = match &expr.ty {
                    CheckedTy::FnPtr { params, ret } => (params.clone(), (**ret).clone()),
                    other => (Vec::new(), other.clone()),
                };
                let wrapper_idx = self.prog.get_or_create_builtin_wrapper(
                    path,
                    type_args,
                    &param_tys,
                    &ret_ty,
                    span,
                )?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::LoadFn {
                        dst,
                        fn_idx: wrapper_idx,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::Tuple(elems) => {
                if elems.is_empty() && expr.ty == CheckedTy::Unit {
                    let dst = self.alloc_reg()?;
                    self.emit(Op::LoadUnit { dst }, span);
                    return Ok(dst);
                }
                let mut regs = Vec::with_capacity(elems.len());
                for e in elems {
                    let r = self.compile_expr(e)?;
                    regs.push(r);
                }
                for &r in &regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(Op::MakeTuple { dst, elems: regs }, span);
                Ok(dst)
            }
            CheckedExprKind::Array(elems) => {
                let mut regs = Vec::with_capacity(elems.len());
                for e in elems {
                    let r = self.compile_expr(e)?;
                    regs.push(r);
                }
                for &r in &regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(Op::MakeArray { dst, elems: regs }, span);
                Ok(dst)
            }
            CheckedExprKind::ArrayRepeat { value, count } => {
                let val = self.compile_expr(value)?;
                if *count > 0 {
                    self.unmark_temp_drop(val);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeArrayRepeat {
                        dst,
                        val,
                        count: *count,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::VecLit(elems) => {
                let mut regs = Vec::with_capacity(elems.len());
                for e in elems {
                    let r = self.compile_expr(e)?;
                    regs.push(r);
                }
                for &r in &regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(Op::MakeVec { dst, elems: regs }, span);
                Ok(dst)
            }
            CheckedExprKind::VecRepeat { value, count } => {
                let val = self.compile_expr(value)?;
                let cnt = self.compile_expr(count)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeVecRepeat {
                        dst,
                        val,
                        count: cnt,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::StructLit {
                struct_id,
                fields,
                rest,
            } => self.compile_struct_lit(*struct_id, fields, rest.as_deref(), span),
            CheckedExprKind::CapStructLit { cap_type, fields } => {
                let kind = if expr.ty == CheckedTy::RegexMatch {
                    CapStructKind::RegexMatch
                } else {
                    CapStructKind::Cap(*cap_type)
                };
                let mut fregs = Vec::with_capacity(fields.len());
                for (name, val_expr) in fields {
                    let r = self.compile_expr(val_expr)?;
                    fregs.push((name.clone(), r));
                }
                for &(_, r) in &fregs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(Op::MakeCapStruct { dst, kind, fields: fregs }, span);
                Ok(dst)
            }
            CheckedExprKind::EnumVariantLit {
                enum_id,
                variant_idx,
                fields,
            } => {
                let total_fields = self
                    .prog
                    .checked
                    .enums
                    .get(enum_id.0)
                    .and_then(|e| e.variants.get(*variant_idx))
                    .map(|v| match &v.kind {
                        CheckedStructKind::Named(fs) => fs.len(),
                        CheckedStructKind::Tuple(ts) => ts.len(),
                        CheckedStructKind::Unit => 0,
                    })
                    .unwrap_or(fields.len());
                let mut ordered: Vec<Option<Reg>> = vec![None; total_fields];
                for (idx, val_expr) in fields {
                    let r = self.compile_expr(val_expr)?;
                    if *idx < ordered.len() {
                        ordered[*idx] = Some(r);
                    }
                }
                let mut fregs = Vec::with_capacity(ordered.len());
                for r in ordered {
                    let reg = r.ok_or_else(|| {
                        CompileError::new("missing enum variant field during compilation", span)
                    })?;
                    fregs.push(reg);
                }
                for &r in &fregs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeEnum {
                        dst,
                        enum_id: enum_id.0 as u32,
                        variant_idx: *variant_idx,
                        fields: fregs,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::BuiltinVariantLit { kind, fields } => {
                let mut fregs = Vec::with_capacity(fields.len());
                for (name, val_expr) in fields {
                    let r = self.compile_expr(val_expr)?;
                    fregs.push((name.clone(), r));
                }
                for &(_, r) in &fregs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst,
                        kind: kind.clone(),
                        fields: fregs,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::Field {
                base,
                field_name,
                field_idx,
            } => {
                let base_reg = self.compile_read_base(base)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::ReadField {
                        dst,
                        base: base_reg,
                        field_idx: *field_idx,
                        field_name: field_name.clone(),
                    },
                    span,
                );
                if self.ty_needs_drop(&expr.ty)
                    && matches!(
                        &base.ty,
                        CheckedTy::Struct(_) | CheckedTy::Tuple(_) | CheckedTy::Box(_)
                    )
                    && let Some(fidx) = *field_idx
                {
                    let clear_base = if matches!(
                        &base.kind,
                        CheckedExprKind::AutoDeref(inner)
                            | CheckedExprKind::Unary {
                                op: UnaryOp::Deref,
                                expr: inner,
                            } if matches!(inner.ty, CheckedTy::Box(_))
                    ) {
                        let tmp = self.alloc_reg()?;
                        self.emit(
                            Op::DerefRead {
                                dst: tmp,
                                ptr_reg: base_reg,
                            },
                            span,
                        );
                        tmp
                    } else {
                        base_reg
                    };
                    self.emit(
                        Op::ClearMoved {
                            base: clear_base,
                            field_idx: fidx as u32,
                            dyn_idx: None,
                        },
                        span,
                    );
                }
                Ok(dst)
            }
            CheckedExprKind::Index { base, index, kind } => {
                let base_reg = self.compile_read_base(base)?;
                let idx_reg = self.compile_expr(index)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::ReadIndex {
                        dst,
                        base: base_reg,
                        idx: idx_reg,
                        kind: *kind,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::Unary { op, expr: inner } => match op {
                UnaryOp::Deref => {
                    let ptr_reg = self.compile_deref_read_ptr(inner, &expr.ty)?;
                    let dst = self.alloc_reg()?;
                    self.emit(Op::DerefRead { dst, ptr_reg }, span);
                    if self.ty_needs_drop(&expr.ty) && matches!(&inner.ty, CheckedTy::Box(_)) {
                        self.emit(
                            Op::ClearMoved {
                                base: ptr_reg,
                                field_idx: 0,
                                dyn_idx: None,
                            },
                            span,
                        );
                    }
                    Ok(dst)
                }
                UnaryOp::Neg | UnaryOp::Not => {
                    let src = self.compile_expr(inner)?;
                    let ty = ScalarTy::from_checked_ty(&expr.ty).ok_or_else(|| {
                        CompileError::new(
                            format!("unsupported unary operand type {:?}", expr.ty),
                            span,
                        )
                    })?;
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::Unary {
                            dst,
                            op: *op,
                            src,
                            ty,
                        },
                        span,
                    );
                    Ok(dst)
                }
            },
            CheckedExprKind::Ref { is_mut, expr: inner }
            | CheckedExprKind::AutoRef { is_mut, expr: inner } => {
                self.compile_place_ref(inner, *is_mut, span)
            }
            CheckedExprKind::AutoDeref(inner) => {
                let ptr_reg = self.compile_deref_read_ptr(inner, &expr.ty)?;
                let dst = self.alloc_reg()?;
                self.emit(Op::DerefRead { dst, ptr_reg }, span);
                if self.ty_needs_drop(&expr.ty) && matches!(&inner.ty, CheckedTy::Box(_)) {
                    self.emit(
                        Op::ClearMoved {
                            base: ptr_reg,
                            field_idx: 0,
                            dyn_idx: None,
                        },
                        span,
                    );
                }
                Ok(dst)
            }
            CheckedExprKind::Unsize { expr: inner, kind } => match kind {
                UnsizeKind::BoxToDyn { vtable_id } => {
                    let boxed_val = self.compile_expr(inner)?;
                    self.unmark_temp_drop(boxed_val);
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::BoxToDyn {
                            dst,
                            boxed_val,
                            vtable_id: vtable_id.0 as u32,
                        },
                        span,
                    );
                    Ok(dst)
                }
                UnsizeKind::ArrayToSlice => {
                    let src = self.compile_expr(inner)?;
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::UnsizeRef {
                            dst,
                            src,
                            kind: UnsizeRefKind::ArrayToSlice,
                        },
                        span,
                    );
                    Ok(dst)
                }
                UnsizeKind::DerefStr => {
                    let src = self.compile_expr(inner)?;
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::UnsizeRef {
                            dst,
                            src,
                            kind: UnsizeRefKind::DerefStr,
                        },
                        span,
                    );
                    Ok(dst)
                }
                UnsizeKind::DerefSlice => {
                    let src = self.compile_expr(inner)?;
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::UnsizeRef {
                            dst,
                            src,
                            kind: UnsizeRefKind::DerefSlice,
                        },
                        span,
                    );
                    Ok(dst)
                }
                UnsizeKind::RefMutToRef => {
                    let src = self.compile_expr(inner)?;
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::UnsizeRef {
                            dst,
                            src,
                            kind: UnsizeRefKind::RefMutToRef,
                        },
                        span,
                    );
                    Ok(dst)
                }
                UnsizeKind::ToDynError => {
                    let src = self.compile_expr(inner)?;
                    if matches!(expr.ty, CheckedTy::Box(_)) {
                        self.unmark_temp_drop(src);
                    }
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::CallBuiltin {
                            dst,
                            path: "Error::to_dyn".to_owned(),
                            type_args: vec![expr.ty.clone()],
                            args: vec![src],
                        },
                        span,
                    );
                    Ok(dst)
                }
            },
            CheckedExprKind::Binary { op, lhs, rhs } => self.compile_binary(*op, lhs, rhs, &expr.ty, span),
            CheckedExprKind::Assign { target, op, value } => {
                self.compile_assign(target, *op, value, span)
            }
            CheckedExprKind::Cast {
                expr: inner,
                target_ty,
            } => self.compile_cast(inner, target_ty, span),
            CheckedExprKind::Try { expr: inner, kind } => self.compile_try(inner, *kind, span),
            CheckedExprKind::Await(inner) => self.compile_await_expr(inner, span),
            CheckedExprKind::CallFn { fn_id, args } => {
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    let r = self.compile_expr(a)?;
                    arg_regs.push(r);
                }
                for &r in &arg_regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                if self.prog.checked.functions[fn_id.0].is_async {
                    self.emit(
                        Op::MakeFuture {
                            dst,
                            fn_idx: fn_id.0 as FnIdx,
                            captures: Vec::new(),
                            args: arg_regs,
                        },
                        span,
                    );
                } else {
                    self.emit(
                        Op::Call {
                            dst,
                            fn_idx: fn_id.0 as FnIdx,
                            args: arg_regs,
                        },
                        span,
                    );
                }
                Ok(dst)
            }
            CheckedExprKind::CallBuiltin {
                path,
                args,
                type_args,
            } => self.compile_call_builtin(path, args, type_args, &expr.ty, span),
            CheckedExprKind::CallMethod {
                receiver,
                receiver_kind,
                target,
                args,
            } => self.compile_call_method(receiver, *receiver_kind, target, args, &expr.ty, span),
            CheckedExprKind::CallClosure { callee, args, kind } => {
                let is_owned_fnonce = *kind == ClosureKind::FnOnce
                    && matches!(callee.ty, CheckedTy::Closure { .. });
                let closure = if is_owned_fnonce {
                    self.compile_expr(callee)?
                } else if matches!(callee.kind, CheckedExprKind::Var(_)) {
                    self.compile_borrow_expr(callee)?
                } else {
                    self.compile_borrow_read(callee)?
                };
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    let r = self.compile_expr(a)?;
                    arg_regs.push(r);
                }
                if is_owned_fnonce {
                    self.unmark_temp_drop(closure);
                }
                for &r in &arg_regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst,
                        closure,
                        args: arg_regs,
                    },
                    span,
                );
                if is_owned_fnonce && self.ty_needs_drop(&callee.ty) {
                    self.emit(Op::DropVal { src: closure }, span);
                }
                Ok(dst)
            }
            CheckedExprKind::Closure(cid) => {
                let cl = self.prog.checked.closures[cid.0].clone();
                let (captures, clear_regs) = self.prepare_closure_captures(&cl.captures, span)?;
                let fn_idx = if cl.is_async {
                    self.prog.get_or_create_async_closure_wrapper(*cid, span)?
                } else {
                    self.prog.closure_fn_idx(*cid)
                };
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeClosure {
                        dst,
                        fn_idx,
                        captures,
                    },
                    span,
                );
                for r in clear_regs {
                    self.emit(Op::LoadUnit { dst: r }, span);
                }
                Ok(dst)
            }
            CheckedExprKind::AsyncBlock(cid) => {
                let cl = self.prog.checked.closures[cid.0].clone();
                let (captures, clear_regs) = self.prepare_closure_captures(&cl.captures, span)?;
                let fn_idx = self.prog.closure_fn_idx(*cid);
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeFuture {
                        dst,
                        fn_idx,
                        captures,
                        args: Vec::new(),
                    },
                    span,
                );
                for r in clear_regs {
                    self.emit(Op::LoadUnit { dst: r }, span);
                }
                Ok(dst)
            }
            CheckedExprKind::Range {
                start,
                end,
                inclusive,
            } => {
                let start_reg = match start {
                    Some(s) => Some(self.compile_expr(s)?),
                    None => None,
                };
                let end_reg = match end {
                    Some(e) => Some(self.compile_expr(e)?),
                    None => None,
                };
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::MakeRange {
                        dst,
                        start: start_reg,
                        end: end_reg,
                        inclusive: *inclusive,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::Block(b) => self.compile_block(b),
            CheckedExprKind::Let { pat, scrutinee } => {
                // `CheckedExprKind::Let` should only be lowered inside `If`/`While`/`Match` guard conditions;
                // compile conservatively if reached standalone.
                self.push_temp_frame();
                let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(scrutinee, pat)?;
                let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);
                let mut fail_patches = Vec::new();
                let mut bindings = Vec::new();
                let canonical = BTreeMap::new();
                self.compile_pat_inner(
                    pat,
                    &scrut,
                    &canonical,
                    &mut fail_patches,
                    &mut bindings,
                    false,
                )?;
                self.commit_bindings(&bindings, span, true)?;
                self.emit_temp_drops_for_top_frame();
                let dst = self.alloc_reg()?;
                self.emit(Op::LoadBool { dst, val: true }, span);
                let done_jmp = self.emit_jump_placeholder(span);
                let fail_pc = self.current_pc();
                self.patch_all(fail_patches, fail_pc);
                self.emit(Op::LoadBool { dst, val: false }, span);
                let end_pc = self.current_pc();
                self.patch_jump(done_jmp, end_pc);
                Ok(dst)
            }
            CheckedExprKind::If {
                cond,
                then_branch,
                else_branch,
            } => self.compile_if(cond, then_branch, else_branch.as_deref(), span),
            CheckedExprKind::IfLet {
                pat,
                scrutinee,
                then_branch,
                else_branch,
            } => self.compile_if_let(pat, scrutinee, then_branch, else_branch.as_deref(), span),
            CheckedExprKind::Match { scrutinee, arms } => {
                self.compile_match(scrutinee, arms, span)
            }
            CheckedExprKind::Loop { label, body } => self.compile_loop(label.clone(), body, span),
            CheckedExprKind::While { label, cond, body } => {
                self.compile_while(label.clone(), cond, body, span)
            }
            CheckedExprKind::WhileLet {
                label,
                pat,
                scrutinee,
                body,
            } => self.compile_while_let(label.clone(), pat, scrutinee, body, span),
            CheckedExprKind::For {
                label,
                pat,
                iter,
                body,
            } => self.compile_for(label.clone(), pat, iter, body, span),
            CheckedExprKind::Break { label, value } => {
                self.compile_break(label.as_deref(), value.as_deref(), span)
            }
            CheckedExprKind::Continue { label } => self.compile_continue(label.as_deref(), span),
            CheckedExprKind::Return { value } => {
                let r = match value {
                    Some(v) => {
                        let rv = self.compile_expr(v)?;
                        self.unmark_temp_drop(rv);
                        rv
                    }
                    None => {
                        let u = self.alloc_reg()?;
                        self.emit(Op::LoadUnit { dst: u }, span);
                        u
                    }
                };
                self.emit_drops_from_depth(0, 0, Some(r), span);
                self.emit(Op::Return(r), span);
                let unreachable_dst = self.alloc_reg()?;
                Ok(unreachable_dst)
            }
            CheckedExprKind::Matches { expr: e, pat, guard } => {
                self.compile_matches_macro(e, pat, guard.as_deref(), span)
            }
            CheckedExprKind::FormatCall {
                kind,
                writer,
                template,
                args,
            } => self.compile_format_call(*kind, writer.as_deref(), template, args, span),
            CheckedExprKind::Assert { cond, message } => {
                self.push_temp_frame();
                let c = self.compile_expr(cond)?;
                self.emit_temp_drops_for_top_frame();
                let ok_jmp = self.emit_jump_if_true_placeholder(c, span);
                let msg = match message {
                    Some((tpl, args)) => Some(self.compile_format_to_reg(tpl, args, span)?),
                    None => {
                        let pool_idx = self.prog.intern_string("assertion failed");
                        let m = self.alloc_reg()?;
                        self.emit(Op::LoadStr { dst: m, pool_idx }, span);
                        Some(m)
                    }
                };
                self.emit(
                    Op::Panic {
                        kind: PanicKind::Panic,
                        msg,
                    },
                    span,
                );
                let end_pc = self.current_pc();
                self.patch_jump(ok_jmp, end_pc);
                let dst = self.alloc_reg()?;
                self.emit(Op::LoadUnit { dst }, span);
                Ok(dst)
            }
            CheckedExprKind::AssertEq {
                negate,
                left,
                right,
                message,
            } => {
                let l_reg = self.compile_borrow_expr(left)?;
                let r_reg = self.compile_borrow_expr(right)?;
                let cmp = self.alloc_reg()?;
                self.emit(
                    Op::CmpVal {
                        dst: cmp,
                        op: if *negate { BinOp::Ne } else { BinOp::Eq },
                        lhs: l_reg,
                        rhs: r_reg,
                    },
                    span,
                );
                let ok_jmp = self.emit_jump_if_true_placeholder(cmp, span);
                let custom_msg = match message {
                    Some((tpl, args)) => Some(self.compile_format_to_reg(tpl, args, span)?),
                    None => None,
                };
                self.emit(
                    Op::AssertEqFail {
                        negate: *negate,
                        left: l_reg,
                        right: r_reg,
                        custom_msg,
                    },
                    span,
                );
                let end_pc = self.current_pc();
                self.patch_jump(ok_jmp, end_pc);
                let dst = self.alloc_reg()?;
                self.emit(Op::LoadUnit { dst }, span);
                Ok(dst)
            }
            CheckedExprKind::AssertMatches {
                expr: e,
                pat,
                guard,
                pat_text,
                message,
            } => self.compile_assert_matches(
                e,
                pat,
                guard.as_deref(),
                pat_text,
                message.as_ref(),
                span,
            ),
            CheckedExprKind::Panic { kind, message } => {
                let msg = match message {
                    Some((tpl, args)) => Some(self.compile_format_to_reg(tpl, args, span)?),
                    None => None,
                };
                self.emit(Op::Panic { kind: *kind, msg }, span);
                let dst = self.alloc_reg()?;
                Ok(dst)
            }
        }
    }

    fn compile_lit(&mut self, lit: &CheckedLit, span: Span) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        match lit {
            CheckedLit::Bool(val) => {
                self.emit(Op::LoadBool { dst, val: *val }, span);
            }
            CheckedLit::Char(val) => {
                self.emit(Op::LoadChar { dst, val: *val }, span);
            }
            CheckedLit::Int { val, ty } => {
                let sty = ScalarTy::from_checked_ty(ty).ok_or_else(|| {
                    CompileError::new(format!("invalid integer literal type {ty:?}"), span)
                })?;
                self.emit(
                    Op::LoadInt {
                        dst,
                        val: *val,
                        ty: sty,
                    },
                    span,
                );
            }
            CheckedLit::UInt(val) => {
                self.emit(Op::LoadU128 { dst, val: *val }, span);
            }
            CheckedLit::Float(val) => {
                self.emit(
                    Op::LoadFloat {
                        dst,
                        bits: val.to_bits(),
                    },
                    span,
                );
            }
            CheckedLit::Float32(val) => {
                self.emit(
                    Op::LoadF32 {
                        dst,
                        bits: val.to_bits(),
                    },
                    span,
                );
            }
            CheckedLit::Str(s) => {
                let pool_idx = self.prog.intern_string(s);
                self.emit(Op::LoadStr { dst, pool_idx }, span);
            }
            CheckedLit::Byte(b) => {
                self.emit(
                    Op::LoadInt {
                        dst,
                        val: *b as i128,
                        ty: ScalarTy::U8,
                    },
                    span,
                );
            }
            CheckedLit::ByteStr(bs) => {
                let pool_idx = self.prog.intern_bytes(bs);
                self.emit(Op::LoadBytes { dst, pool_idx }, span);
            }
        }
        Ok(dst)
    }

    fn compile_struct_lit(
        &mut self,
        struct_id: StructId,
        fields: &[(usize, CheckedExpr)],
        rest: Option<&CheckedExpr>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let total_fields = self
            .prog
            .checked
            .structs
            .get(struct_id.0)
            .map(|s| match &s.kind {
                CheckedStructKind::Named(fs) => fs.len(),
                CheckedStructKind::Tuple(ts) => ts.len(),
                CheckedStructKind::Unit => 0,
            })
            .unwrap_or(fields.len());
        let mut ordered: Vec<Option<Reg>> = vec![None; total_fields];
        let mut explicit_regs = Vec::with_capacity(fields.len());
        for (idx, val_expr) in fields {
            let r = self.compile_expr(val_expr)?;
            explicit_regs.push(r);
            if *idx < ordered.len() {
                ordered[*idx] = Some(r);
            }
        }
        if let Some(rest_expr) = rest {
            let rest_reg = self.compile_expr(rest_expr)?;
            let field_drops: Vec<bool> = self
                .prog
                .checked
                .structs
                .get(struct_id.0)
                .map(|s| match &s.kind {
                    CheckedStructKind::Named(fs) => {
                        fs.iter().map(|f| self.ty_needs_drop(&f.ty)).collect()
                    }
                    CheckedStructKind::Tuple(ts) => {
                        ts.iter().map(|t| self.ty_needs_drop(t)).collect()
                    }
                    CheckedStructKind::Unit => Vec::new(),
                })
                .unwrap_or_default();
            for (idx, slot) in ordered.iter_mut().enumerate() {
                if slot.is_none() {
                    let fr = self.alloc_reg()?;
                    self.emit(
                        Op::GetStructField {
                            dst: fr,
                            src: rest_reg,
                            field_idx: idx,
                        },
                        span,
                    );
                    if field_drops.get(idx).copied().unwrap_or(false) {
                        self.emit(
                            Op::ClearMoved {
                                base: rest_reg,
                                field_idx: idx as u32,
                                dyn_idx: None,
                            },
                            span,
                        );
                    }
                    *slot = Some(fr);
                }
            }
        }
        let mut fregs = Vec::with_capacity(ordered.len());
        for r in ordered {
            let reg = r.ok_or_else(|| {
                CompileError::new("missing struct field during compilation", span)
            })?;
            fregs.push(reg);
        }
        for r in explicit_regs {
            self.unmark_temp_drop(r);
        }
        let dst = self.alloc_reg()?;
        self.emit(
            Op::MakeStruct {
                dst,
                struct_id: struct_id.0 as u32,
                fields: fregs,
            },
            span,
        );
        Ok(dst)
    }

    /// Compiles the base expression of a `Field` or `Index` read without copying/moving
    /// Reads a borrow-place or deref target without moving out of locals/fields
    /// or registering spurious temporary drops on borrowed lvalues.
    fn compile_borrow_read(&mut self, expr: &CheckedExpr) -> Result<Reg, CompileError> {
        match &expr.kind {
            CheckedExprKind::Var(vid) => self.ensure_var_reg(*vid),
            CheckedExprKind::Field {
                base,
                field_name,
                field_idx,
            } => {
                let sub_reg = self.compile_read_base(base)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::ReadField {
                        dst,
                        base: sub_reg,
                        field_idx: *field_idx,
                        field_name: field_name.clone(),
                    },
                    expr.span,
                );
                Ok(dst)
            }
            CheckedExprKind::Index { base, index, kind } => {
                let sub_reg = self.compile_read_base(base)?;
                let idx_reg = self.compile_expr(index)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::ReadIndex {
                        dst,
                        base: sub_reg,
                        idx: idx_reg,
                        kind: *kind,
                    },
                    expr.span,
                );
                Ok(dst)
            }
            CheckedExprKind::AutoDeref(inner)
            | CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => {
                let ptr_reg = self.compile_borrow_read(inner)?;
                let dst = self.alloc_reg()?;
                self.emit(Op::DerefRead { dst, ptr_reg }, expr.span);
                Ok(dst)
            }
            _ => self.compile_expr(expr),
        }
    }

    /// Compiles a dereference operand without moving or dropping non-box smart pointers (`&T`, `Rc`,
    /// `RefGuard`) or `Box<T>` when reading a `Copy` pointee.
    fn compile_deref_read_ptr(
        &mut self,
        inner: &CheckedExpr,
        deref_ty: &CheckedTy,
    ) -> Result<Reg, CompileError> {
        if matches!(
            &inner.ty,
            CheckedTy::Ref { .. } | CheckedTy::Rc(_) | CheckedTy::RefGuard { .. }
        ) || (matches!(&inner.ty, CheckedTy::Box(_)) && !self.ty_needs_drop(deref_ty))
        {
            self.compile_borrow_read(inner)
        } else {
            self.compile_expr(inner)
        }
    }

    /// Reads the base container of a `Field` or `Index` expression without moving out of
    /// an outer `Var` or needlessly dereferencing the innermost `&T` / `Box<T>`.
    fn compile_read_base(&mut self, base: &CheckedExpr) -> Result<Reg, CompileError> {
        match &base.kind {
            CheckedExprKind::Var(_)
            | CheckedExprKind::Field { .. }
            | CheckedExprKind::Index { .. } => self.compile_borrow_read(base),
            CheckedExprKind::AutoDeref(inner)
            | CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => {
                // `ReadField` / `ReadIndex` in the VM reads through one level of Ref/Box/Rc/RefGuard;
                // unwrap any outer layers cleanly without moving or marking local variables for drop.
                self.compile_borrow_read(inner)
            }
            _ => self.compile_expr(base),
        }
    }

    /// Produces a register holding a `Value::Ref` pointing to the place denoted by `expr`
    /// (spilling rvalues into a temporary register first).
    fn compile_place_ref(
        &mut self,
        expr: &CheckedExpr,
        is_mut: bool,
        span: Span,
    ) -> Result<Reg, CompileError> {
        match &expr.kind {
            CheckedExprKind::Var(vid) => {
                let src = self.ensure_var_reg(*vid)?;
                let dst = self.alloc_reg()?;
                self.emit(Op::RefLocal { dst, src, is_mut }, span);
                Ok(dst)
            }
            CheckedExprKind::Field {
                base,
                field_name,
                field_idx,
            } => {
                let base_reg = self.compile_lvalue_base(base, is_mut, span)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefField {
                        dst,
                        base: base_reg,
                        field_idx: *field_idx,
                        field_name: field_name.clone(),
                        is_mut,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::Index { base, index, kind } => {
                let base_reg = self.compile_lvalue_base(base, is_mut, span)?;
                let idx_reg = self.compile_expr(index)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefIndex {
                        dst,
                        base: base_reg,
                        idx: idx_reg,
                        kind: *kind,
                        is_mut,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::AutoDeref(inner)
            | CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => {
                let ptr_reg = self.compile_borrow_read(inner)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefDeref {
                        dst,
                        ptr_reg,
                        is_mut,
                    },
                    span,
                );
                Ok(dst)
            }
            CheckedExprKind::Unsize {
                expr: inner,
                kind:
                    kind @ (UnsizeKind::DerefStr | UnsizeKind::DerefSlice | UnsizeKind::ArrayToSlice),
            } => {
                let inner_ref = self.compile_place_ref(inner, is_mut, span)?;
                let dst = self.alloc_reg()?;
                let rkind = match kind {
                    UnsizeKind::DerefStr => UnsizeRefKind::DerefStr,
                    UnsizeKind::DerefSlice => UnsizeRefKind::DerefSlice,
                    UnsizeKind::ArrayToSlice => UnsizeRefKind::ArrayToSlice,
                    _ => unreachable!(),
                };
                self.emit(
                    Op::UnsizeRef {
                        dst,
                        src: inner_ref,
                        kind: rkind,
                    },
                    span,
                );
                Ok(dst)
            }
            _ => {
                // Rvalue temporary spill (e.g. `&42`, `&foo()`)
                let val_reg = self.compile_expr(expr)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefLocal {
                        dst,
                        src: val_reg,
                        is_mut,
                    },
                    span,
                );
                Ok(dst)
            }
        }
    }

    /// Returns a register that can be mutated/projected in place by `RefField`/`RefIndex`/`WriteField`/`WriteIndex`.
    fn compile_lvalue_base(
        &mut self,
        base: &CheckedExpr,
        is_mut: bool,
        span: Span,
    ) -> Result<Reg, CompileError> {
        match &base.kind {
            CheckedExprKind::Var(vid) => self.ensure_var_reg(*vid),
            CheckedExprKind::AutoDeref(inner)
            | CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            } => self.compile_borrow_read(inner),
            CheckedExprKind::Field { .. } | CheckedExprKind::Index { .. } => {
                self.compile_place_ref(base, is_mut, span)
            }
            _ => self.compile_expr(base),
        }
    }

    fn compile_binary(
        &mut self,
        op: BinOp,
        lhs: &CheckedExpr,
        rhs: &CheckedExpr,
        res_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        // Short-circuit logical operators
        if op == BinOp::And {
            let dst = self.alloc_reg()?;
            let l_reg = self.compile_expr(lhs)?;
            self.emit(Op::LoadBool { dst, val: false }, span);
            let short = self.emit_jump_if_false_placeholder(l_reg, span);
            let r_reg = self.compile_expr(rhs)?;
            self.emit(Op::Move { dst, src: r_reg }, span);
            let end_pc = self.current_pc();
            self.patch_jump(short, end_pc);
            return Ok(dst);
        }
        if op == BinOp::Or {
            let dst = self.alloc_reg()?;
            let l_reg = self.compile_expr(lhs)?;
            self.emit(Op::LoadBool { dst, val: true }, span);
            let short = self.emit_jump_if_true_placeholder(l_reg, span);
            let r_reg = self.compile_expr(rhs)?;
            self.emit(Op::Move { dst, src: r_reg }, span);
            let end_pc = self.current_pc();
            self.patch_jump(short, end_pc);
            return Ok(dst);
        }

        let is_cmp = op.is_comparison();
        let l_reg = if is_cmp {
            self.compile_borrow_expr(lhs)?
        } else {
            self.compile_expr(lhs)?
        };
        let r_reg = if is_cmp {
            self.compile_borrow_expr(rhs)?
        } else {
            self.compile_expr(rhs)?
        };
        let dst = self.alloc_reg()?;

        if is_cmp {
            if let (Some(lt), Some(rt)) = (
                ScalarTy::from_checked_ty(&lhs.ty),
                ScalarTy::from_checked_ty(&rhs.ty),
            ) {
                let cmp_ty = if lt == rt {
                    Some(lt)
                } else if matches!(
                    (lt, rt),
                    (ScalarTy::String, ScalarTy::Str) | (ScalarTy::Str, ScalarTy::String)
                ) {
                    Some(ScalarTy::Str)
                } else {
                    None
                };
                if let Some(ty) = cmp_ty {
                    self.emit(
                        Op::Binary {
                            dst,
                            op,
                            lhs: l_reg,
                            rhs: r_reg,
                            ty,
                        },
                        span,
                    );
                    return Ok(dst);
                }
            }
            self.emit(
                Op::CmpVal {
                    dst,
                    op,
                    lhs: l_reg,
                    rhs: r_reg,
                },
                span,
            );
            return Ok(dst);
        }

        let ty = ScalarTy::from_checked_ty(res_ty).ok_or_else(|| {
            CompileError::new(
                format!("unsupported binary operator {op:?} on type {res_ty:?}"),
                span,
            )
        })?;
        self.emit(
            Op::Binary {
                dst,
                op,
                lhs: l_reg,
                rhs: r_reg,
                ty,
            },
            span,
        );
        Ok(dst)
    }

    fn compile_assign(
        &mut self,
        target: &CheckedExpr,
        op: Option<BinOp>,
        value: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;

        // String += &str -> String::push_str(&mut target, rhs)
        if op == Some(BinOp::Add) && target.ty == CheckedTy::String {
            let recv_ref = self.compile_place_ref(target, true, span)?;
            let val_reg = self.compile_expr(value)?;
            self.emit(
                Op::CallMethod {
                    dst,
                    receiver: recv_ref,
                    receiver_kind: MethodReceiverKind::RefMut,
                    owner: "String".to_owned(),
                    method: "push_str".to_owned(),
                    type_args: Vec::new(),
                    args: vec![val_reg],
                },
                span,
            );
            return Ok(dst);
        }

        match &target.kind {
            CheckedExprKind::Var(vid) => {
                let var_reg = self.ensure_var_reg(*vid)?;
                if let Some(cop) = op {
                    let ty = ScalarTy::from_checked_ty(&target.ty).ok_or_else(|| {
                        CompileError::new(
                            format!("unsupported compound assign type {:?}", target.ty),
                            span,
                        )
                    })?;
                    let rhs_reg = if let CheckedExprKind::Var(rv) = &value.kind
                        && self.is_copy(&value.ty)
                    {
                        self.ensure_var_reg(*rv)?
                    } else {
                        let r = self.compile_expr(value)?;
                        self.unmark_temp_drop(r);
                        r
                    };
                    self.emit(
                        Op::Binary {
                            dst: var_reg,
                            op: cop,
                            lhs: var_reg,
                            rhs: rhs_reg,
                            ty,
                        },
                        span,
                    );
                } else {
                    let rhs_reg = self.compile_expr(value)?;
                    self.unmark_temp_drop(rhs_reg);
                    if self.ty_needs_drop(&target.ty) {
                        self.emit(Op::DropVal { src: var_reg }, span);
                    }
                    self.emit(
                        Op::Assign {
                            dst: var_reg,
                            src: rhs_reg,
                        },
                        span,
                    );
                }
            }
            CheckedExprKind::Field {
                base,
                field_name,
                field_idx,
            } => {
                let base_reg = self.compile_lvalue_base(base, true, span)?;
                let rhs_reg = self.compile_expr(value)?;
                self.unmark_temp_drop(rhs_reg);
                let val_reg = if let Some(cop) = op {
                    let ty = ScalarTy::from_checked_ty(&target.ty).ok_or_else(|| {
                        CompileError::new(
                            format!("unsupported compound assign type {:?}", target.ty),
                            span,
                        )
                    })?;
                    let cur = self.alloc_reg()?;
                    self.emit(
                        Op::ReadField {
                            dst: cur,
                            base: base_reg,
                            field_idx: *field_idx,
                            field_name: field_name.clone(),
                        },
                        span,
                    );
                    let next = self.alloc_reg()?;
                    self.emit(
                        Op::Binary {
                            dst: next,
                            op: cop,
                            lhs: cur,
                            rhs: rhs_reg,
                            ty,
                        },
                        span,
                    );
                    next
                } else {
                    rhs_reg
                };
                self.emit(
                    Op::WriteField {
                        base: base_reg,
                        field_idx: *field_idx,
                        field_name: field_name.clone(),
                        val: val_reg,
                    },
                    span,
                );
            }
            CheckedExprKind::Index { base, index, kind } => {
                let base_reg = self.compile_lvalue_base(base, true, span)?;
                let idx_reg = self.compile_expr(index)?;
                let rhs_reg = self.compile_expr(value)?;
                self.unmark_temp_drop(rhs_reg);
                let val_reg = if let Some(cop) = op {
                    let ty = ScalarTy::from_checked_ty(&target.ty).ok_or_else(|| {
                        CompileError::new(
                            format!("unsupported compound assign type {:?}", target.ty),
                            span,
                        )
                    })?;
                    let cur = self.alloc_reg()?;
                    self.emit(
                        Op::ReadIndex {
                            dst: cur,
                            base: base_reg,
                            idx: idx_reg,
                            kind: *kind,
                        },
                        span,
                    );
                    let next = self.alloc_reg()?;
                    self.emit(
                        Op::Binary {
                            dst: next,
                            op: cop,
                            lhs: cur,
                            rhs: rhs_reg,
                            ty,
                        },
                        span,
                    );
                    next
                } else {
                    rhs_reg
                };
                self.emit(
                    Op::WriteIndex {
                        base: base_reg,
                        idx: idx_reg,
                        kind: *kind,
                        val: val_reg,
                    },
                    span,
                );
            }
            CheckedExprKind::Unary {
                op: UnaryOp::Deref,
                expr: inner,
            }
            | CheckedExprKind::AutoDeref(inner) => {
                let ptr_reg = self.compile_borrow_read(inner)?;
                let rhs_reg = self.compile_expr(value)?;
                self.unmark_temp_drop(rhs_reg);
                let val_reg = if let Some(cop) = op {
                    let ty = ScalarTy::from_checked_ty(&target.ty).ok_or_else(|| {
                        CompileError::new(
                            format!("unsupported compound assign type {:?}", target.ty),
                            span,
                        )
                    })?;
                    let cur = self.alloc_reg()?;
                    self.emit(Op::DerefRead { dst: cur, ptr_reg }, span);
                    let next = self.alloc_reg()?;
                    self.emit(
                        Op::Binary {
                            dst: next,
                            op: cop,
                            lhs: cur,
                            rhs: rhs_reg,
                            ty,
                        },
                        span,
                    );
                    next
                } else {
                    rhs_reg
                };
                self.emit(
                    Op::DerefWrite {
                        ptr_reg,
                        val: val_reg,
                    },
                    span,
                );
            }
            other => {
                return Err(CompileError::new(
                    format!("invalid assignment target {other:?}"),
                    span,
                ));
            }
        }

        self.emit(Op::LoadUnit { dst }, span);
        Ok(dst)
    }

    fn compile_cast(
        &mut self,
        inner: &CheckedExpr,
        target_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let src = self.compile_expr(inner)?;
        let to = ScalarTy::from_checked_ty(target_ty).ok_or_else(|| {
            CompileError::new(format!("unsupported cast target type {target_ty:?}"), span)
        })?;

        if matches!(inner.ty, CheckedTy::Enum(_) | CheckedTy::DiffTag) {
            let disc = self.alloc_reg()?;
            self.emit(Op::EnumDiscriminant { dst: disc, src }, span);
            let dst = self.alloc_reg()?;
            self.emit(
                Op::Cast {
                    dst,
                    src: disc,
                    from: ScalarTy::I64,
                    to,
                },
                span,
            );
            return Ok(dst);
        }

        let from = ScalarTy::from_checked_ty(&inner.ty).ok_or_else(|| {
            CompileError::new(
                format!("unsupported cast source type {:?}", inner.ty),
                span,
            )
        })?;
        let dst = self.alloc_reg()?;
        self.emit(
            Op::Cast {
                dst,
                src,
                from,
                to,
            },
            span,
        );
        Ok(dst)
    }

    fn compile_try(
        &mut self,
        inner: &CheckedExpr,
        kind: TryKind,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let val_reg = self.compile_expr(inner)?;
        self.unmark_temp_drop(val_reg);
        let ok_flag = self.alloc_reg()?;
        match kind {
            TryKind::Option => {
                self.emit(
                    Op::TestBuiltinVariant {
                        dst_bool: ok_flag,
                        src: val_reg,
                        kind: BuiltinVariantKind::OptionSome,
                    },
                    span,
                );
                let ok_jmp = self.emit_jump_if_true_placeholder(ok_flag, span);
                let none_reg = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: none_reg,
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    span,
                );
                self.emit_drops_from_depth(0, 0, Some(none_reg), span);
                self.emit(Op::Return(none_reg), span);
                let ok_pc = self.current_pc();
                self.patch_jump(ok_jmp, ok_pc);
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::GetBuiltinField {
                        dst,
                        src: val_reg,
                        field_idx: 0,
                        field_name: None,
                    },
                    span,
                );
                Ok(dst)
            }
            TryKind::Result {
                convert_err_from,
                from_fn,
            } => {
                self.emit(
                    Op::TestBuiltinVariant {
                        dst_bool: ok_flag,
                        src: val_reg,
                        kind: BuiltinVariantKind::ResultOk,
                    },
                    span,
                );
                let ok_jmp = self.emit_jump_if_true_placeholder(ok_flag, span);
                let err_reg = self.alloc_reg()?;
                self.emit(
                    Op::GetBuiltinField {
                        dst: err_reg,
                        src: val_reg,
                        field_idx: 0,
                        field_name: None,
                    },
                    span,
                );
                let final_err = if let Some(fid) = from_fn {
                    let conv = self.alloc_reg()?;
                    self.emit(
                        Op::Call {
                            dst: conv,
                            fn_idx: fid.0 as FnIdx,
                            args: vec![err_reg],
                        },
                        span,
                    );
                    conv
                } else if convert_err_from {
                    let from_ty = match &inner.ty {
                        CheckedTy::Result { err, .. } => (**err).clone(),
                        _ => CheckedTy::TineError,
                    };
                    let conv = self.alloc_reg()?;
                    self.emit(
                        Op::CallBuiltin {
                            dst: conv,
                            path: "From::from".to_owned(),
                            type_args: vec![from_ty, CheckedTy::TineError],
                            args: vec![err_reg],
                        },
                        span,
                    );
                    conv
                } else {
                    err_reg
                };
                let res_err = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res_err,
                        kind: BuiltinVariantKind::ResultErr,
                        fields: vec![(None, final_err)],
                    },
                    span,
                );
                self.emit_drops_from_depth(0, 0, Some(res_err), span);
                self.emit(Op::Return(res_err), span);
                let ok_pc = self.current_pc();
                self.patch_jump(ok_jmp, ok_pc);
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::GetBuiltinField {
                        dst,
                        src: val_reg,
                        field_idx: 0,
                        field_name: None,
                    },
                    span,
                );
                Ok(dst)
            }
        }
    }

    fn compile_await_expr(&mut self, inner: &CheckedExpr, span: Span) -> Result<Reg, CompileError> {
        match &inner.kind {
            CheckedExprKind::CallFn { fn_id, args }
                if self.prog.checked.functions[fn_id.0].is_async =>
            {
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    let r = self.compile_expr(a)?;
                    arg_regs.push(r);
                }
                for &r in &arg_regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::Call {
                        dst,
                        fn_idx: fn_id.0 as FnIdx,
                        args: arg_regs,
                    },
                    span,
                );
                return Ok(dst);
            }
            CheckedExprKind::CallMethod {
                receiver,
                receiver_kind,
                target: MethodTarget::Fn(fn_id),
                args,
            } if self.prog.checked.functions[fn_id.0].is_async => {
                let recv = self.compile_expr(receiver)?;
                let mut call_args = Vec::with_capacity(args.len() + 1);
                if *receiver_kind != MethodReceiverKind::None {
                    call_args.push(recv);
                }
                for a in args {
                    let r = self.compile_expr(a)?;
                    call_args.push(r);
                }
                if *receiver_kind == MethodReceiverKind::Value {
                    self.unmark_temp_drop(recv);
                }
                let arg_slice = if *receiver_kind != MethodReceiverKind::None {
                    &call_args[1..]
                } else {
                    &call_args[..]
                };
                for &r in arg_slice {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::Call {
                        dst,
                        fn_idx: fn_id.0 as FnIdx,
                        args: call_args,
                    },
                    span,
                );
                return Ok(dst);
            }
            CheckedExprKind::CallMethod {
                receiver,
                receiver_kind,
                target:
                    MethodTarget::CapMethod {
                        cap_type,
                        method,
                        is_async: true,
                        host_method,
                    },
                args,
            } => {
                let recv = self.compile_expr(receiver)?;
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    let r = self.compile_expr(a)?;
                    arg_regs.push(r);
                }
                if *receiver_kind == MethodReceiverKind::Value {
                    self.unmark_temp_drop(recv);
                }
                for &r in &arg_regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::CapCall {
                        dst,
                        receiver: Some(recv),
                        cap_type: cap_type.clone(),
                        method: method.clone(),
                        host_method: host_method.clone(),
                        is_async: true,
                        args: arg_regs,
                    },
                    span,
                );
                return Ok(dst);
            }
            CheckedExprKind::CallBuiltin { path, args, .. }
                if path == "tine_std::cx::join_all" || path == "tine_std::cx::join_any" =>
            {
                let is_any = path == "tine_std::cx::join_any";
                let method = if is_any { "join_any" } else { "join_all" };
                let r0 = self.compile_expr(&args[0])?;
                self.unmark_temp_drop(r0);
                let dst = self.alloc_reg()?;
                let is_future_join = matches!(
                    &args[0].ty,
                    CheckedTy::Vec(elem) if matches!(elem.as_ref(), CheckedTy::Future(_))
                );
                if is_future_join {
                    self.emit(
                        Op::JoinFutures {
                            dst,
                            items: r0,
                            is_any,
                        },
                        span,
                    );
                } else {
                    self.emit(
                        Op::CapCall {
                            dst,
                            receiver: None,
                            cap_type: "Agents".to_owned(),
                            method: method.to_owned(),
                            host_method: Some(method.to_owned()),
                            is_async: true,
                            args: vec![r0],
                        },
                        span,
                    );
                }
                return Ok(dst);
            }
            _ => {}
        }
        let fut = self.compile_expr(inner)?;
        self.unmark_temp_drop(fut);
        let dst = self.alloc_reg()?;
        self.emit(Op::AwaitFuture { dst, future: fut }, span);
        Ok(dst)
    }

    fn compile_call_builtin(
        &mut self,
        path: &str,
        args: &[CheckedExpr],
        type_args: &[CheckedTy],
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let mut arg_regs = Vec::with_capacity(args.len());
        let mut arg_tys = Vec::with_capacity(args.len());
        for a in args {
            arg_tys.push(a.ty.clone());
            let r = self.compile_expr(a)?;
            arg_regs.push(r);
        }
        for &r in &arg_regs {
            self.unmark_temp_drop(r);
        }
        let dst = self.alloc_reg()?;
        self.compile_builtin_call_regs(dst, path, type_args, &arg_regs, &arg_tys, ret_ty, span)?;
        Ok(dst)
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_builtin_call_regs(
        &mut self,
        dst: Reg,
        path: &str,
        type_args: &[CheckedTy],
        arg_regs: &[Reg],
        arg_tys: &[CheckedTy],
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<(), CompileError> {
        if path.starts_with("__struct_ctor_")
            && let CheckedTy::Struct(sid) = ret_ty
        {
            self.emit(
                Op::MakeStruct {
                    dst,
                    struct_id: sid.0 as u32,
                    fields: arg_regs.to_vec(),
                },
                span,
            );
            return Ok(());
        }
        if let Some(rest) = path.strip_prefix("__enum_ctor_")
            && let CheckedTy::Enum(eid) = ret_ty
        {
            let vidx = rest
                .rsplit('_')
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(0);
            self.emit(
                Op::MakeEnum {
                    dst,
                    enum_id: eid.0 as u32,
                    variant_idx: vidx,
                    fields: arg_regs.to_vec(),
                },
                span,
            );
            return Ok(());
        }

        let builtin_variant = match path {
            "Option::Some" => Some(BuiltinVariantKind::OptionSome),
            "Result::Ok" => Some(BuiltinVariantKind::ResultOk),
            "Result::Err" => Some(BuiltinVariantKind::ResultErr),
            "JsonValue::Bool" => Some(BuiltinVariantKind::JsonBool),
            "JsonValue::Int" => Some(BuiltinVariantKind::JsonInt),
            "JsonValue::Float" => Some(BuiltinVariantKind::JsonFloat),
            "JsonValue::String" => Some(BuiltinVariantKind::JsonString),
            "JsonValue::Array" => Some(BuiltinVariantKind::JsonArray),
            "JsonValue::Object" => Some(BuiltinVariantKind::JsonObject),
            _ => path
                .strip_prefix("TineError::")
                .map(|v| BuiltinVariantKind::TineError(v.to_owned())),
        };
        if let Some(kind) = builtin_variant {
            let fields = arg_regs.iter().map(|&r| (None, r)).collect();
            self.emit(Op::MakeBuiltinVariant { dst, kind, fields }, span);
            return Ok(());
        }

        match path {
            "Box::new" => {
                let val = *arg_regs
                    .first()
                    .ok_or_else(|| CompileError::new("Box::new expects 1 arg", span))?;
                self.emit(Op::BoxNew { dst, val }, span);
            }
            "Clone::clone" => {
                let src = *arg_regs
                    .first()
                    .ok_or_else(|| CompileError::new("Clone::clone expects 1 arg", span))?;
                let arg_ty = arg_tys.first();
                if arg_ty == Some(ret_ty) {
                    if self.is_copy(ret_ty) {
                        self.emit(Op::Copy { dst, src }, span);
                    } else {
                        self.emit(Op::CloneVal { dst, src }, span);
                    }
                } else {
                    let tmp = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: tmp,
                            ptr_reg: src,
                        },
                        span,
                    );
                    self.emit(Op::CloneVal { dst, src: tmp }, span);
                }
            }
            "ToString::to_string" => {
                let recv = *arg_regs
                    .first()
                    .ok_or_else(|| CompileError::new("ToString::to_string expects 1 arg", span))?;
                self.emit(
                    Op::CallMethod {
                        dst,
                        receiver: recv,
                        receiver_kind: MethodReceiverKind::Ref,
                        owner: "ToString".to_owned(),
                        method: "to_string".to_owned(),
                        type_args: Vec::new(),
                        args: Vec::new(),
                    },
                    span,
                );
            }
            "std::mem::drop" => {
                let src = *arg_regs
                    .first()
                    .ok_or_else(|| CompileError::new("std::mem::drop expects 1 arg", span))?;
                self.emit(Op::DropVal { src }, span);
                self.emit(Op::LoadUnit { dst }, span);
            }
            "tine_std::cx::join_all" | "tine_std::cx::join_any" => {
                let is_any = path == "tine_std::cx::join_any";
                let method = if is_any { "join_any" } else { "join_all" };
                let is_future_join = arg_tys
                    .first()
                    .is_some_and(|t| matches!(t, CheckedTy::Vec(elem) if matches!(elem.as_ref(), CheckedTy::Future(_))));
                if is_future_join {
                    let items = *arg_regs
                        .first()
                        .ok_or_else(|| CompileError::new("join expects 1 arg", span))?;
                    let thunk = self.prog.get_or_create_join_thunk(is_any, span)?;
                    self.emit(
                        Op::MakeFuture {
                            dst,
                            fn_idx: thunk,
                            captures: Vec::new(),
                            args: vec![items],
                        },
                        span,
                    );
                } else {
                    self.emit(
                        Op::MakeCapFuture {
                            dst,
                            receiver: None,
                            cap_type: "Agents".to_owned(),
                            method: method.to_owned(),
                            host_method: Some(method.to_owned()),
                            args: arg_regs.to_vec(),
                        },
                        span,
                    );
                }
            }
            _ if path == "Default::default" || path.ends_with("::default") => {
                self.compile_default_value(ret_ty, dst, span)?;
            }
            _ => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: path.to_owned(),
                        type_args: type_args.to_vec(),
                        args: arg_regs.to_vec(),
                    },
                    span,
                );
            }
        }
        Ok(())
    }

    fn compile_default_value(
        &mut self,
        ty: &CheckedTy,
        dst: Reg,
        span: Span,
    ) -> Result<(), CompileError> {
        match ty {
            CheckedTy::Bool => {
                self.emit(Op::LoadBool { dst, val: false }, span);
            }
            CheckedTy::Char => {
                self.emit(Op::LoadChar { dst, val: '\0' }, span);
            }
            CheckedTy::I8
            | CheckedTy::I16
            | CheckedTy::I32
            | CheckedTy::I64
            | CheckedTy::I128
            | CheckedTy::Isize
            | CheckedTy::U8
            | CheckedTy::U16
            | CheckedTy::U32
            | CheckedTy::U64
            | CheckedTy::Usize => {
                let sty = ScalarTy::from_checked_ty(ty).unwrap();
                self.emit(
                    Op::LoadInt {
                        dst,
                        val: 0,
                        ty: sty,
                    },
                    span,
                );
            }
            CheckedTy::U128 => {
                self.emit(Op::LoadU128 { dst, val: 0 }, span);
            }
            CheckedTy::F32 => {
                self.emit(
                    Op::LoadF32 {
                        dst,
                        bits: 0.0f32.to_bits(),
                    },
                    span,
                );
            }
            CheckedTy::F64 => {
                self.emit(
                    Op::LoadFloat {
                        dst,
                        bits: 0.0f64.to_bits(),
                    },
                    span,
                );
            }
            CheckedTy::Unit => {
                self.emit(Op::LoadUnit { dst }, span);
            }
            CheckedTy::FmtError => {
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst,
                        kind: BuiltinVariantKind::FmtError,
                        fields: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::String => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "String::new".to_owned(),
                        type_args: Vec::new(),
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::Vec(_) => {
                self.emit(
                    Op::MakeVec {
                        dst,
                        elems: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::Option(_) => {
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst,
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::BTreeMap { key, val } => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "BTreeMap::new".to_owned(),
                        type_args: vec![(**key).clone(), (**val).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::HashMap { key, val } => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "HashMap::new".to_owned(),
                        type_args: vec![(**key).clone(), (**val).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::BTreeSet(elem) => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "BTreeSet::new".to_owned(),
                        type_args: vec![(**elem).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::HashSet(elem) => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "HashSet::new".to_owned(),
                        type_args: vec![(**elem).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::Box(inner) => {
                let inner_reg = self.alloc_reg()?;
                self.compile_default_value(inner, inner_reg, span)?;
                self.emit(Op::BoxNew { dst, val: inner_reg }, span);
            }
            CheckedTy::Rc(inner) => {
                let inner_reg = self.alloc_reg()?;
                self.compile_default_value(inner, inner_reg, span)?;
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "Rc::new".to_owned(),
                        type_args: vec![(**inner).clone()],
                        args: vec![inner_reg],
                    },
                    span,
                );
            }
            CheckedTy::Weak(inner) => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "Weak::new".to_owned(),
                        type_args: vec![(**inner).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::RefCell(inner) => {
                let inner_reg = self.alloc_reg()?;
                self.compile_default_value(inner, inner_reg, span)?;
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "RefCell::new".to_owned(),
                        type_args: vec![(**inner).clone()],
                        args: vec![inner_reg],
                    },
                    span,
                );
            }
            CheckedTy::Cell(inner) => {
                let inner_reg = self.alloc_reg()?;
                self.compile_default_value(inner, inner_reg, span)?;
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "Cell::new".to_owned(),
                        type_args: vec![(**inner).clone()],
                        args: vec![inner_reg],
                    },
                    span,
                );
            }
            CheckedTy::Tuple(elems) => {
                let mut regs = Vec::with_capacity(elems.len());
                for e in elems {
                    let r = self.alloc_reg()?;
                    self.compile_default_value(e, r, span)?;
                    regs.push(r);
                }
                self.emit(Op::MakeTuple { dst, elems: regs }, span);
            }
            CheckedTy::Array { elem, len } => {
                let r = self.alloc_reg()?;
                self.compile_default_value(elem, r, span)?;
                self.emit(
                    Op::MakeArrayRepeat {
                        dst,
                        val: r,
                        count: *len,
                    },
                    span,
                );
            }
            CheckedTy::Struct(sid) => {
                let sdef = self
                    .prog
                    .checked
                    .structs
                    .get(sid.0)
                    .ok_or_else(|| CompileError::new("unknown struct in Default::default", span))?
                    .clone();
                let field_tys: Vec<CheckedTy> = match &sdef.kind {
                    CheckedStructKind::Named(fs) => fs.iter().map(|f| f.ty.clone()).collect(),
                    CheckedStructKind::Tuple(ts) => ts.clone(),
                    CheckedStructKind::Unit => Vec::new(),
                };
                let mut fregs = Vec::with_capacity(field_tys.len());
                for ft in &field_tys {
                    let r = self.alloc_reg()?;
                    self.compile_default_value(ft, r, span)?;
                    fregs.push(r);
                }
                self.emit(
                    Op::MakeStruct {
                        dst,
                        struct_id: sid.0 as u32,
                        fields: fregs,
                    },
                    span,
                );
            }
            other => {
                self.emit(
                    Op::CallBuiltin {
                        dst,
                        path: "Default::default".to_owned(),
                        type_args: vec![other.clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
        }
        Ok(())
    }

    fn compile_call_method(
        &mut self,
        receiver: &CheckedExpr,
        receiver_kind: MethodReceiverKind,
        target: &MethodTarget,
        args: &[CheckedExpr],
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        match target {
            MethodTarget::Fn(fn_id) => {
                let recv = self.compile_expr(receiver)?;
                let mut call_args = Vec::with_capacity(args.len() + 1);
                if receiver_kind != MethodReceiverKind::None {
                    call_args.push(recv);
                }
                for a in args {
                    let r = self.compile_expr(a)?;
                    call_args.push(r);
                }
                if receiver_kind == MethodReceiverKind::Value {
                    self.unmark_temp_drop(recv);
                }
                let arg_slice = if receiver_kind != MethodReceiverKind::None {
                    &call_args[1..]
                } else {
                    &call_args[..]
                };
                for &r in arg_slice {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                if self.prog.checked.functions[fn_id.0].is_async {
                    self.emit(
                        Op::MakeFuture {
                            dst,
                            fn_idx: fn_id.0 as FnIdx,
                            captures: Vec::new(),
                            args: call_args,
                        },
                        span,
                    );
                } else {
                    self.emit(
                        Op::Call {
                            dst,
                            fn_idx: fn_id.0 as FnIdx,
                            args: call_args,
                        },
                        span,
                    );
                }
                Ok(dst)
            }
            MethodTarget::TraitDyn { method_idx, .. } => {
                let dyn_obj = self.compile_expr(receiver)?;
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    let r = self.compile_expr(a)?;
                    arg_regs.push(r);
                }
                if receiver_kind == MethodReceiverKind::Value {
                    self.unmark_temp_drop(dyn_obj);
                }
                for &r in &arg_regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::CallDyn {
                        dst,
                        dyn_obj,
                        method_idx: *method_idx,
                        args: arg_regs,
                    },
                    span,
                );
                Ok(dst)
            }
            MethodTarget::CapMethod {
                cap_type,
                method,
                is_async,
                host_method,
            } => {
                let recv = self.compile_expr(receiver)?;
                let mut arg_regs = Vec::with_capacity(args.len());
                for a in args {
                    let r = self.compile_expr(a)?;
                    arg_regs.push(r);
                }
                if receiver_kind == MethodReceiverKind::Value {
                    self.unmark_temp_drop(recv);
                }
                for &r in &arg_regs {
                    self.unmark_temp_drop(r);
                }
                let dst = self.alloc_reg()?;
                if *is_async {
                    self.emit(
                        Op::MakeCapFuture {
                            dst,
                            receiver: Some(recv),
                            cap_type: cap_type.clone(),
                            method: method.clone(),
                            host_method: host_method.clone(),
                            args: arg_regs,
                        },
                        span,
                    );
                } else {
                    self.emit(
                        Op::CapCall {
                            dst,
                            receiver: Some(recv),
                            cap_type: cap_type.clone(),
                            method: method.clone(),
                            host_method: host_method.clone(),
                            is_async: false,
                            args: arg_regs,
                        },
                        span,
                    );
                }
                Ok(dst)
            }
            MethodTarget::Builtin {
                owner,
                method,
                type_args,
            } => self.compile_builtin_method(
                receiver,
                receiver_kind,
                owner,
                method,
                type_args,
                args,
                ret_ty,
                span,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_builtin_method(
        &mut self,
        receiver: &CheckedExpr,
        receiver_kind: MethodReceiverKind,
        owner: &str,
        method: &str,
        type_args: &[CheckedTy],
        args: &[CheckedExpr],
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        if owner == "GenericBound" {
            return Err(CompileError::new(
                format!("unmonomorphized generic bound method `{method}`"),
                span,
            ));
        }

        // Clone::clone
        if owner == "Clone" && method == "clone" {
            let recv = self.compile_expr(receiver)?;
            let dst = self.alloc_reg()?;
            if &receiver.ty == ret_ty {
                if self.is_copy(ret_ty) {
                    self.emit(Op::Copy { dst, src: recv }, span);
                } else {
                    self.emit(Op::CloneVal { dst, src: recv }, span);
                }
            } else {
                let tmp = self.alloc_reg()?;
                self.emit(
                    Op::DerefRead {
                        dst: tmp,
                        ptr_reg: recv,
                    },
                    span,
                );
                self.emit(Op::CloneVal { dst, src: tmp }, span);
            }
            return Ok(dst);
        }

        // Iterator constructors
        match (owner, method) {
            ("str", "chars") => return self.emit_iter_make(receiver, IterKind::StrChars, None, span),
            ("str", "bytes") => return self.emit_iter_make(receiver, IterKind::StrBytes, None, span),
            ("str", "lines") => return self.emit_iter_make(receiver, IterKind::StrLines, None, span),
            ("str", "split") => {
                let pat = args
                    .first()
                    .map(|a| self.compile_expr(a))
                    .transpose()?;
                return self.emit_iter_make(receiver, IterKind::StrSplit, pat, span);
            }
            ("str", "split_whitespace" | "split_ascii_whitespace") => {
                return self.emit_iter_make(receiver, IterKind::StrSplitWhitespace, None, span);
            }
            ("Vec", "into_iter") => {
                return self.emit_iter_make(receiver, IterKind::VecIntoIter, None, span);
            }
            ("Array", "into_iter") => {
                return self.emit_iter_make(receiver, IterKind::ArrayIntoIter, None, span);
            }
            ("Slice", "iter") => {
                return self.emit_iter_make(receiver, IterKind::SliceIter, None, span);
            }
            ("Slice", "into_iter") => {
                let kind = if matches!(receiver.ty, CheckedTy::Ref { is_mut: true, .. }) {
                    IterKind::SliceIterMut
                } else {
                    IterKind::SliceIter
                };
                return self.emit_iter_make(receiver, kind, None, span);
            }
            ("Slice", "iter_mut") => {
                return self.emit_iter_make(receiver, IterKind::SliceIterMut, None, span);
            }
            ("BTreeMap" | "HashMap", "iter") => {
                return self.emit_iter_make(receiver, IterKind::MapIter, None, span);
            }
            ("BTreeMap" | "HashMap", "iter_mut") => {
                return self.emit_iter_make(receiver, IterKind::MapIterMut, None, span);
            }
            ("BTreeMap" | "HashMap", "into_iter") => {
                return self.emit_iter_make(receiver, IterKind::MapIntoIter, None, span);
            }
            ("BTreeMap" | "HashMap", "keys") => {
                return self.emit_iter_make(receiver, IterKind::MapKeys, None, span);
            }
            ("BTreeMap" | "HashMap", "values") => {
                return self.emit_iter_make(receiver, IterKind::MapValues, None, span);
            }
            ("BTreeMap" | "HashMap", "values_mut") => {
                return self.emit_iter_make(receiver, IterKind::MapValuesMut, None, span);
            }
            ("BTreeMap" | "HashMap", "into_keys") => {
                return self.emit_iter_make(receiver, IterKind::MapIntoKeys, None, span);
            }
            ("BTreeMap" | "HashMap", "into_values") => {
                return self.emit_iter_make(receiver, IterKind::MapIntoValues, None, span);
            }
            ("BTreeSet" | "HashSet", "iter") => {
                return self.emit_iter_make(receiver, IterKind::SetIter, None, span);
            }
            ("BTreeSet" | "HashSet", "into_iter") => {
                return self.emit_iter_make(receiver, IterKind::SetIntoIter, None, span);
            }
            ("Option", "iter") => {
                return self.emit_iter_make(receiver, IterKind::OptionIter, None, span);
            }
            ("Option", "into_iter") => {
                return self.emit_iter_make(receiver, IterKind::OptionIntoIter, None, span);
            }
            ("Range", "into_iter") => {
                let kind = match &receiver.ty {
                    CheckedTy::RangeInclusive(_) => IterKind::RangeInclusive,
                    _ => IterKind::Range,
                };
                return self.emit_iter_make(receiver, kind, None, span);
            }
            _ => {}
        }

        // Iterator methods (adapters & compiled consumers)
        if owner == "Iterator" {
            return self.compile_iterator_method(receiver, method, args, ret_ty, span);
        }

        // Higher-order & Default methods on Option / Result / bool / Ordering / Vec / Map / MapEntry
        match (owner, method) {
            ("Option", "unwrap_or_else") if args.len() == 1 => {
                return self.compile_option_unwrap_or_else(receiver, &args[0], span);
            }
            ("Option", "unwrap_or_default") => {
                return self.compile_option_unwrap_or_default(receiver, ret_ty, span);
            }
            ("Option", "map") if args.len() == 1 => {
                return self.compile_option_map(receiver, &args[0], span);
            }
            ("Option", "and_then") if args.len() == 1 => {
                return self.compile_option_and_then(receiver, &args[0], span);
            }
            ("Option", "or_else") if args.len() == 1 => {
                return self.compile_option_or_else(receiver, &args[0], span);
            }
            ("Option", "ok_or_else") if args.len() == 1 => {
                return self.compile_option_ok_or_else(receiver, &args[0], span);
            }
            ("Option", "filter") if args.len() == 1 => {
                return self.compile_option_filter(receiver, &args[0], span);
            }
            ("Result", "unwrap_or_else") if args.len() == 1 => {
                return self.compile_result_unwrap_or_else(receiver, &args[0], span);
            }
            ("Result", "unwrap_or_default") => {
                return self.compile_result_unwrap_or_default(receiver, ret_ty, span);
            }
            ("Result", "map") if args.len() == 1 => {
                return self.compile_result_map(receiver, &args[0], span);
            }
            ("Result", "map_err") if args.len() == 1 => {
                return self.compile_result_map_err(receiver, &args[0], span);
            }
            ("Result", "and_then") if args.len() == 1 => {
                return self.compile_result_and_then(receiver, &args[0], span);
            }
            ("bool", "then") if args.len() == 1 => {
                return self.compile_bool_then(receiver, &args[0], span);
            }
            ("Ordering", "then_with") if args.len() == 1 => {
                return self.compile_ordering_then_with(receiver, &args[0], span);
            }
            ("Vec", "retain") if args.len() == 1 => {
                return self.compile_vec_retain(receiver, &args[0], span);
            }
            ("Vec", "extend") if args.len() == 1 => {
                return self.compile_vec_extend(receiver, &args[0], span);
            }
            ("BTreeMap" | "HashMap", "extend") if args.len() == 1 => {
                return self.compile_map_extend(owner, receiver, &args[0], span);
            }
            ("MapEntry", "or_default") => {
                let recv = self.compile_expr(receiver)?;
                self.unmark_temp_drop(recv);
                let val_ty = match ret_ty {
                    CheckedTy::Ref { inner, .. } => (**inner).clone(),
                    other => other.clone(),
                };
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::CallMethod {
                        dst,
                        receiver: recv,
                        receiver_kind: MethodReceiverKind::Value,
                        owner: "MapEntry".to_owned(),
                        method: "or_default".to_owned(),
                        type_args: vec![val_ty],
                        args: Vec::new(),
                    },
                    span,
                );
                return Ok(dst);
            }
            ("RefCell" | "Cell", "take") => {
                let recv = self.compile_expr(receiver)?;
                let inner_ty = type_args.first().cloned().unwrap_or_else(|| ret_ty.clone());
                let def_reg = self.alloc_reg()?;
                self.compile_default_value(&inner_ty, def_reg, span)?;
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::CallMethod {
                        dst,
                        receiver: recv,
                        receiver_kind: MethodReceiverKind::Ref,
                        owner: owner.to_owned(),
                        method: "replace".to_owned(),
                        type_args: type_args.to_vec(),
                        args: vec![def_reg],
                    },
                    span,
                );
                return Ok(dst);
            }
            _ => {}
        }

        let recv = self.compile_expr(receiver)?;
        let mut arg_regs = Vec::with_capacity(args.len());
        for a in args {
            let r = self.compile_expr(a)?;
            arg_regs.push(r);
        }
        if receiver_kind == MethodReceiverKind::Value {
            self.unmark_temp_drop(recv);
        }
        for &r in &arg_regs {
            self.unmark_temp_drop(r);
        }
        let dst = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst,
                receiver: recv,
                receiver_kind,
                owner: owner.to_owned(),
                method: method.to_owned(),
                type_args: type_args.to_vec(),
                args: arg_regs,
            },
            span,
        );
        Ok(dst)
    }

    fn emit_iter_make(
        &mut self,
        receiver: &CheckedExpr,
        kind: IterKind,
        extra: Option<Reg>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let src = self.compile_expr(receiver)?;
        if matches!(
            kind,
            IterKind::VecIntoIter
                | IterKind::ArrayIntoIter
                | IterKind::MapIntoIter
                | IterKind::MapIntoKeys
                | IterKind::MapIntoValues
                | IterKind::SetIntoIter
                | IterKind::OptionIntoIter
                | IterKind::UserIter
        ) {
            self.unmark_temp_drop(src);
        }
        if let Some(ex) = extra {
            self.unmark_temp_drop(ex);
        }
        let dst = self.alloc_reg()?;
        self.emit(
            Op::IterMake {
                dst,
                src,
                kind,
                extra,
            },
            span,
        );
        Ok(dst)
    }

    /// Ensures `expr` evaluates to an `Iterator` (wrapping `Range`, `Vec`, `&[T]`, etc. with `IterMake`).
    fn ensure_iter_expr(&mut self, expr: &CheckedExpr) -> Result<(Reg, CheckedTy), CompileError> {
        let span = expr.span;
        let reg = self.compile_expr(expr)?;
        if let Some((kind, item_ty)) = infer_into_iter_kind(&expr.ty) {
            if matches!(
                kind,
                IterKind::VecIntoIter
                    | IterKind::ArrayIntoIter
                    | IterKind::MapIntoIter
                    | IterKind::MapIntoKeys
                    | IterKind::MapIntoValues
                    | IterKind::SetIntoIter
                    | IterKind::OptionIntoIter
                    | IterKind::UserIter
            ) {
                self.unmark_temp_drop(reg);
            }
            let iter_reg = self.alloc_reg()?;
            self.emit(
                Op::IterMake {
                    dst: iter_reg,
                    src: reg,
                    kind,
                    extra: None,
                },
                span,
            );
            self.record_temp_drop(iter_reg, &expr.ty, span);
            Ok((iter_reg, item_ty))
        } else if let Some(next_fid) = match peel_refs_ty(&expr.ty) {
            CheckedTy::Struct(sid) => self.prog.checked.structs.get(sid.0).and_then(|s| s.iter_next_fn),
            CheckedTy::Enum(eid) => self.prog.checked.enums.get(eid.0).and_then(|e| e.iter_next_fn),
            _ => None,
        } {
            self.unmark_temp_drop(reg);
            let item_ty = match self
                .prog
                .checked
                .functions
                .get(next_fid.0)
                .map(|f| &f.ret_ty)
            {
                Some(CheckedTy::Option(inner)) => (**inner).clone(),
                _ => CheckedTy::Unit,
            };
            let iter_reg = self.alloc_reg()?;
            self.emit(
                Op::IterMake {
                    dst: iter_reg,
                    src: reg,
                    kind: IterKind::UserIter,
                    extra: None,
                },
                span,
            );
            self.record_temp_drop(iter_reg, &expr.ty, span);
            Ok((iter_reg, item_ty))
        } else {
            let item_ty = match peel_refs_ty(&expr.ty) {
                CheckedTy::Iterator { item, .. } => (**item).clone(),
                other => other.clone(),
            };
            Ok((reg, item_ty))
        }
    }

    fn compile_iterator_method(
        &mut self,
        receiver: &CheckedExpr,
        method: &str,
        args: &[CheckedExpr],
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        // Direct next() / peek()
        if method == "next" {
            let (iter_reg, _) = self.ensure_iter_expr(receiver)?;
            let dst = self.alloc_reg()?;
            self.emit(
                Op::IterNext {
                    dst_opt: dst,
                    iter: iter_reg,
                },
                span,
            );
            return Ok(dst);
        }
        if method == "peek" {
            let recv = self.compile_expr(receiver)?;
            let dst = self.alloc_reg()?;
            self.emit(
                Op::CallMethod {
                    dst,
                    receiver: recv,
                    receiver_kind: MethodReceiverKind::RefMut,
                    owner: "Iterator".to_owned(),
                    method: "peek".to_owned(),
                    type_args: Vec::new(),
                    args: Vec::new(),
                },
                span,
            );
            return Ok(dst);
        }

        // Adapters -> IterAdapt
        let adapt_kind = match method {
            "map" => Some(IterKind::Map),
            "filter" => Some(IterKind::Filter),
            "filter_map" => Some(IterKind::FilterMap),
            "flat_map" => Some(IterKind::FlatMap),
            "flatten" => Some(IterKind::Flatten),
            "enumerate" => Some(IterKind::Enumerate),
            "zip" => Some(IterKind::Zip),
            "chain" => Some(IterKind::Chain),
            "take" => Some(IterKind::Take),
            "skip" => Some(IterKind::Skip),
            "rev" => Some(IterKind::Rev),
            "peekable" => Some(IterKind::Peekable),
            "copied" => Some(IterKind::Copied),
            "cloned" => Some(IterKind::Cloned),
            "inspect" => Some(IterKind::Inspect),
            _ => None,
        };

        if let Some(kind) = adapt_kind {
            let (iter_reg, _) = self.ensure_iter_expr(receiver)?;
            self.unmark_temp_drop(iter_reg);
            let arg_reg = match args.first() {
                Some(a0) if matches!(kind, IterKind::Zip | IterKind::Chain) => {
                    let (other_iter, _) = self.ensure_iter_expr(a0)?;
                    self.unmark_temp_drop(other_iter);
                    Some(other_iter)
                }
                Some(a0) => {
                    let r = self.compile_expr(a0)?;
                    self.unmark_temp_drop(r);
                    Some(r)
                }
                None => None,
            };
            let dst = self.alloc_reg()?;
            self.emit(
                Op::IterAdapt {
                    dst,
                    iter: iter_reg,
                    kind,
                    arg: arg_reg,
                },
                span,
            );
            return Ok(dst);
        }

        // Compiled consumers over `IterNextJump`
        let (iter_reg, item_ty) = self.ensure_iter_expr(receiver)?;
        match method {
            "fold" if args.len() == 2 => {
                let acc = self.compile_expr(&args[0])?;
                self.unmark_temp_drop(acc);
                let func = self.compile_expr(&args[1])?;
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let new_acc = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst: new_acc,
                        closure: func,
                        args: vec![acc, item],
                    },
                    span,
                );
                self.emit(
                    Op::Move {
                        dst: acc,
                        src: new_acc,
                    },
                    span,
                );
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                Ok(acc)
            }
            "sum" => {
                let ty = ScalarTy::from_checked_ty(ret_ty).ok_or_else(|| {
                    CompileError::new(format!("unsupported sum target type {ret_ty:?}"), span)
                })?;
                let acc = self.alloc_reg()?;
                self.compile_default_value(ret_ty, acc, span)?;
                let loop_head = self.current_pc();
                let raw_item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(raw_item, iter_reg, span);
                let val_reg = if matches!(item_ty, CheckedTy::Ref { .. }) {
                    let d = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: d,
                            ptr_reg: raw_item,
                        },
                        span,
                    );
                    d
                } else {
                    raw_item
                };
                self.emit(
                    Op::Binary {
                        dst: acc,
                        op: BinOp::Add,
                        lhs: acc,
                        rhs: val_reg,
                        ty,
                    },
                    span,
                );
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                Ok(acc)
            }
            "count" => {
                let cnt = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: cnt,
                        val: 0,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let one = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: one,
                        val: 1,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let loop_head = self.current_pc();
                let unused_item = self.alloc_reg()?;
                let exit_jmp =
                    self.emit_iter_next_jump_placeholder(unused_item, iter_reg, span);
                if self.ty_needs_drop(&item_ty) {
                    self.emit(Op::DropVal { src: unused_item }, span);
                }
                self.emit(
                    Op::Binary {
                        dst: cnt,
                        op: BinOp::Add,
                        lhs: cnt,
                        rhs: one,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                Ok(cnt)
            }
            "any" if args.len() == 1 => {
                let pred = self.compile_expr(&args[0])?;
                let res = self.alloc_reg()?;
                self.emit(Op::LoadBool { dst: res, val: false }, span);
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let b = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst: b,
                        closure: pred,
                        args: vec![item],
                    },
                    span,
                );
                let cont_jmp = self.emit_jump_if_false_placeholder(b, span);
                self.emit(Op::LoadBool { dst: res, val: true }, span);
                let found_jmp = self.emit_jump_placeholder(span);
                let cont_pc = self.current_pc();
                self.patch_jump(cont_jmp, cont_pc);
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                self.patch_jump(found_jmp, exit_pc);
                Ok(res)
            }
            "all" if args.len() == 1 => {
                let pred = self.compile_expr(&args[0])?;
                let res = self.alloc_reg()?;
                self.emit(Op::LoadBool { dst: res, val: true }, span);
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let b = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst: b,
                        closure: pred,
                        args: vec![item],
                    },
                    span,
                );
                let cont_jmp = self.emit_jump_if_true_placeholder(b, span);
                self.emit(Op::LoadBool { dst: res, val: false }, span);
                let fail_jmp = self.emit_jump_placeholder(span);
                let cont_pc = self.current_pc();
                self.patch_jump(cont_jmp, cont_pc);
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                self.patch_jump(fail_jmp, exit_pc);
                Ok(res)
            }
            "find" if args.len() == 1 => {
                let pred = self.compile_expr(&args[0])?;
                let res = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    span,
                );
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let item_ref = self.alloc_reg()?;
                self.emit(
                    Op::RefLocal {
                        dst: item_ref,
                        src: item,
                        is_mut: false,
                    },
                    span,
                );
                let b = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst: b,
                        closure: pred,
                        args: vec![item_ref],
                    },
                    span,
                );
                let cont_jmp = self.emit_jump_if_false_placeholder(b, span);
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionSome,
                        fields: vec![(None, item)],
                    },
                    span,
                );
                let found_jmp = self.emit_jump_placeholder(span);
                let cont_pc = self.current_pc();
                self.patch_jump(cont_jmp, cont_pc);
                if self.ty_needs_drop(&item_ty) {
                    self.emit(Op::DropVal { src: item }, span);
                }
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                self.patch_jump(found_jmp, exit_pc);
                Ok(res)
            }
            "position" if args.len() == 1 => {
                let pred = self.compile_expr(&args[0])?;
                let idx = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: idx,
                        val: 0,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let one = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: one,
                        val: 1,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let res = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    span,
                );
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let b = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst: b,
                        closure: pred,
                        args: vec![item],
                    },
                    span,
                );
                let cont_jmp = self.emit_jump_if_false_placeholder(b, span);
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionSome,
                        fields: vec![(None, idx)],
                    },
                    span,
                );
                let found_jmp = self.emit_jump_placeholder(span);
                let cont_pc = self.current_pc();
                self.patch_jump(cont_jmp, cont_pc);
                self.emit(
                    Op::Binary {
                        dst: idx,
                        op: BinOp::Add,
                        lhs: idx,
                        rhs: one,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                self.patch_jump(found_jmp, exit_pc);
                Ok(res)
            }
            "for_each" if args.len() == 1 => {
                let func = self.compile_expr(&args[0])?;
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let unused = self.alloc_reg()?;
                self.emit(
                    Op::CallClosure {
                        dst: unused,
                        closure: func,
                        args: vec![item],
                    },
                    span,
                );
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                let dst = self.alloc_reg()?;
                self.emit(Op::LoadUnit { dst }, span);
                Ok(dst)
            }
            "last" => {
                let res = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    span,
                );
                let has_last = self.alloc_reg()?;
                self.emit(Op::LoadBool { dst: has_last, val: false }, span);
                let last_item = self.alloc_reg()?;
                self.emit(Op::LoadUnit { dst: last_item }, span);
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                if self.ty_needs_drop(&item_ty) {
                    self.emit(Op::DropVal { src: last_item }, span);
                }
                self.emit(
                    Op::Move {
                        dst: last_item,
                        src: item,
                    },
                    span,
                );
                self.emit(Op::LoadBool { dst: has_last, val: true }, span);
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                let empty_jmp = self.emit_jump_if_false_placeholder(has_last, span);
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionSome,
                        fields: vec![(None, last_item)],
                    },
                    span,
                );
                let done_pc = self.current_pc();
                self.patch_jump(empty_jmp, done_pc);
                Ok(res)
            }
            "nth" if args.len() == 1 => {
                let n = self.compile_expr(&args[0])?;
                let zero = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: zero,
                        val: 0,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let one = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: one,
                        val: 1,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let res = self.alloc_reg()?;
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionNone,
                        fields: Vec::new(),
                    },
                    span,
                );
                let loop_head = self.current_pc();
                let item = self.alloc_reg()?;
                let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
                let is_zero = self.alloc_reg()?;
                self.emit(
                    Op::Binary {
                        dst: is_zero,
                        op: BinOp::Eq,
                        lhs: n,
                        rhs: zero,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let dec_jmp = self.emit_jump_if_false_placeholder(is_zero, span);
                self.emit(
                    Op::MakeBuiltinVariant {
                        dst: res,
                        kind: BuiltinVariantKind::OptionSome,
                        fields: vec![(None, item)],
                    },
                    span,
                );
                let found_jmp = self.emit_jump_placeholder(span);
                let dec_pc = self.current_pc();
                self.patch_jump(dec_jmp, dec_pc);
                if self.ty_needs_drop(&item_ty) {
                    self.emit(Op::DropVal { src: item }, span);
                }
                self.emit(
                    Op::Binary {
                        dst: n,
                        op: BinOp::Sub,
                        lhs: n,
                        rhs: one,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                self.emit(Op::Jump(loop_head), span);
                let exit_pc = self.current_pc();
                self.patch_jump(exit_jmp, exit_pc);
                self.patch_jump(found_jmp, exit_pc);
                Ok(res)
            }
            "min" | "max" => self.compile_iter_min_max(iter_reg, &item_ty, method == "min", span),
            "min_by_key" | "max_by_key" if args.len() == 1 => self.compile_iter_min_max_by_key(
                iter_reg,
                &item_ty,
                &args[0],
                method == "min_by_key",
                span,
            ),
            "collect" => self.compile_iter_collect(iter_reg, &item_ty, ret_ty, span),
            other => Err(CompileError::new(
                format!("unsupported Iterator method `{other}`"),
                span,
            )),
        }
    }

    fn compile_iter_min_max(
        &mut self,
        iter_reg: Reg,
        item_ty: &CheckedTy,
        is_min: bool,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let item_needs_drop = self.ty_needs_drop(item_ty);
        let res = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst: res,
                kind: BuiltinVariantKind::OptionNone,
                fields: Vec::new(),
            },
            span,
        );
        let best = self.alloc_reg()?;
        let empty_jmp = self.emit_iter_next_jump_placeholder(best, iter_reg, span);

        let loop_head = self.current_pc();
        let item = self.alloc_reg()?;
        let finish_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);

        let item_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: item_ref,
                src: item,
                is_mut: false,
            },
            span,
        );
        let best_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: best_ref,
                src: best,
                is_mut: false,
            },
            span,
        );
        let ord = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst: ord,
                receiver: item_ref,
                receiver_kind: MethodReceiverKind::Ref,
                owner: "Ord".to_owned(),
                method: "cmp".to_owned(),
                type_args: Vec::new(),
                args: vec![best_ref],
            },
            span,
        );
        let is_less = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_less,
                src: ord,
                kind: BuiltinVariantKind::OrderingLess,
            },
            span,
        );
        // min: replace best when item < best (is_less == true)
        // max: replace best when item >= best (is_less == false, matching Iterator::max last-wins tiebreak)
        let replace_jmp = if is_min {
            self.emit_jump_if_true_placeholder(is_less, span)
        } else {
            self.emit_jump_if_false_placeholder(is_less, span)
        };
        if item_needs_drop {
            self.emit(Op::DropVal { src: item }, span);
        }
        self.emit(Op::Jump(loop_head), span);

        let replace_pc = self.current_pc();
        self.patch_jump(replace_jmp, replace_pc);
        if item_needs_drop {
            self.emit(Op::DropVal { src: best }, span);
        }
        self.emit(
            Op::Move {
                dst: best,
                src: item,
            },
            span,
        );
        self.emit(Op::Jump(loop_head), span);

        let finish_pc = self.current_pc();
        self.patch_jump(finish_jmp, finish_pc);
        self.emit(
            Op::MakeBuiltinVariant {
                dst: res,
                kind: BuiltinVariantKind::OptionSome,
                fields: vec![(None, best)],
            },
            span,
        );

        let done_pc = self.current_pc();
        self.patch_jump(empty_jmp, done_pc);
        Ok(res)
    }

    fn compile_iter_min_max_by_key(
        &mut self,
        iter_reg: Reg,
        item_ty: &CheckedTy,
        key_fn_expr: &CheckedExpr,
        is_min: bool,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let item_needs_drop = self.ty_needs_drop(item_ty);
        let key_needs_drop = match &key_fn_expr.ty {
            CheckedTy::FnPtr { ret, .. } | CheckedTy::Closure { ret, .. } => self.ty_needs_drop(ret),
            _ => true,
        };
        let key_fn = self.compile_expr(key_fn_expr)?;
        let res = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst: res,
                kind: BuiltinVariantKind::OptionNone,
                fields: Vec::new(),
            },
            span,
        );
        let best_item = self.alloc_reg()?;
        let empty_jmp = self.emit_iter_next_jump_placeholder(best_item, iter_reg, span);

        let best_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: best_ref,
                src: best_item,
                is_mut: false,
            },
            span,
        );
        let best_key = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: best_key,
                closure: key_fn,
                args: vec![best_ref],
            },
            span,
        );

        let loop_head = self.current_pc();
        let item = self.alloc_reg()?;
        let finish_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);

        let item_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: item_ref,
                src: item,
                is_mut: false,
            },
            span,
        );
        let key = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: key,
                closure: key_fn,
                args: vec![item_ref],
            },
            span,
        );

        let k_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: k_ref,
                src: key,
                is_mut: false,
            },
            span,
        );
        let bk_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: bk_ref,
                src: best_key,
                is_mut: false,
            },
            span,
        );
        let ord = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst: ord,
                receiver: k_ref,
                receiver_kind: MethodReceiverKind::Ref,
                owner: "Ord".to_owned(),
                method: "cmp".to_owned(),
                type_args: Vec::new(),
                args: vec![bk_ref],
            },
            span,
        );
        let is_less = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_less,
                src: ord,
                kind: BuiltinVariantKind::OrderingLess,
            },
            span,
        );
        let replace_jmp = if is_min {
            self.emit_jump_if_true_placeholder(is_less, span)
        } else {
            self.emit_jump_if_false_placeholder(is_less, span)
        };
        if item_needs_drop {
            self.emit(Op::DropVal { src: item }, span);
        }
        if key_needs_drop {
            self.emit(Op::DropVal { src: key }, span);
        }
        self.emit(Op::Jump(loop_head), span);

        let replace_pc = self.current_pc();
        self.patch_jump(replace_jmp, replace_pc);
        if item_needs_drop {
            self.emit(Op::DropVal { src: best_item }, span);
        }
        if key_needs_drop {
            self.emit(Op::DropVal { src: best_key }, span);
        }
        self.emit(
            Op::Move {
                dst: best_item,
                src: item,
            },
            span,
        );
        self.emit(
            Op::Move {
                dst: best_key,
                src: key,
            },
            span,
        );
        self.emit(Op::Jump(loop_head), span);

        let finish_pc = self.current_pc();
        self.patch_jump(finish_jmp, finish_pc);
        if key_needs_drop {
            self.emit(Op::DropVal { src: best_key }, span);
        }
        self.emit(
            Op::MakeBuiltinVariant {
                dst: res,
                kind: BuiltinVariantKind::OptionSome,
                fields: vec![(None, best_item)],
            },
            span,
        );

        let done_pc = self.current_pc();
        self.patch_jump(empty_jmp, done_pc);
        Ok(res)
    }

    fn compile_iter_collect(
        &mut self,
        iter_reg: Reg,
        item_ty: &CheckedTy,
        target_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        // Handle Result<Container, E> by short-circuiting on the first Err.
        if let CheckedTy::Result { ok: ok_ty, .. } = target_ty {
            let elem_ok_ty = match item_ty {
                CheckedTy::Result { ok, .. } => (**ok).clone(),
                other => other.clone(),
            };
            let (col_reg, col_ref) = self.init_collect_container(ok_ty, span)?;
            let loop_head = self.current_pc();
            let res_item = self.alloc_reg()?;
            let ok_done_jmp = self.emit_iter_next_jump_placeholder(res_item, iter_reg, span);

            let is_ok = self.alloc_reg()?;
            self.emit(
                Op::TestBuiltinVariant {
                    dst_bool: is_ok,
                    src: res_item,
                    kind: BuiltinVariantKind::ResultOk,
                },
                span,
            );
            let err_jmp = self.emit_jump_if_false_placeholder(is_ok, span);
            let ok_val = self.alloc_reg()?;
            self.emit(
                Op::GetBuiltinField {
                    dst: ok_val,
                    src: res_item,
                    field_idx: 0,
                    field_name: None,
                },
                span,
            );
            self.push_collect_item(col_ref, ok_ty, &elem_ok_ty, ok_val, span)?;
            self.emit(Op::Jump(loop_head), span);

            let err_pc = self.current_pc();
            self.patch_jump(err_jmp, err_pc);
            self.emit(Op::DropVal { src: col_reg }, span);
            let dst = self.alloc_reg()?;
            let err_val = self.alloc_reg()?;
            self.emit(
                Op::GetBuiltinField {
                    dst: err_val,
                    src: res_item,
                    field_idx: 0,
                    field_name: None,
                },
                span,
            );
            self.emit(
                Op::MakeBuiltinVariant {
                    dst,
                    kind: BuiltinVariantKind::ResultErr,
                    fields: vec![(None, err_val)],
                },
                span,
            );
            let end_jmp = self.emit_jump_placeholder(span);

            let ok_done_pc = self.current_pc();
            self.patch_jump(ok_done_jmp, ok_done_pc);
            self.emit(
                Op::MakeBuiltinVariant {
                    dst,
                    kind: BuiltinVariantKind::ResultOk,
                    fields: vec![(None, col_reg)],
                },
                span,
            );
            let end_pc = self.current_pc();
            self.patch_jump(end_jmp, end_pc);
            return Ok(dst);
        }

        let (col_reg, col_ref) = self.init_collect_container(target_ty, span)?;
        let loop_head = self.current_pc();
        let item = self.alloc_reg()?;
        let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
        self.push_collect_item(col_ref, target_ty, item_ty, item, span)?;
        self.emit(Op::Jump(loop_head), span);

        let exit_pc = self.current_pc();
        self.patch_jump(exit_jmp, exit_pc);
        Ok(col_reg)
    }

    fn init_collect_container(
        &mut self,
        target_ty: &CheckedTy,
        span: Span,
    ) -> Result<(Reg, Reg), CompileError> {
        let col = self.alloc_reg()?;
        match target_ty {
            CheckedTy::Vec(_) => {
                self.emit(
                    Op::MakeVec {
                        dst: col,
                        elems: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::String => {
                self.emit(
                    Op::CallBuiltin {
                        dst: col,
                        path: "String::new".to_owned(),
                        type_args: Vec::new(),
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::BTreeSet(elem) => {
                self.emit(
                    Op::CallBuiltin {
                        dst: col,
                        path: "BTreeSet::new".to_owned(),
                        type_args: vec![(**elem).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::HashSet(elem) => {
                self.emit(
                    Op::CallBuiltin {
                        dst: col,
                        path: "HashSet::new".to_owned(),
                        type_args: vec![(**elem).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::BTreeMap { key, val } => {
                self.emit(
                    Op::CallBuiltin {
                        dst: col,
                        path: "BTreeMap::new".to_owned(),
                        type_args: vec![(**key).clone(), (**val).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            CheckedTy::HashMap { key, val } => {
                self.emit(
                    Op::CallBuiltin {
                        dst: col,
                        path: "HashMap::new".to_owned(),
                        type_args: vec![(**key).clone(), (**val).clone()],
                        args: Vec::new(),
                    },
                    span,
                );
            }
            other => {
                return Err(CompileError::new(
                    format!("unsupported collect target type {other:?}"),
                    span,
                ));
            }
        }
        let col_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: col_ref,
                src: col,
                is_mut: true,
            },
            span,
        );
        Ok((col, col_ref))
    }

    fn push_collect_item(
        &mut self,
        col_ref: Reg,
        target_ty: &CheckedTy,
        item_ty: &CheckedTy,
        item_reg: Reg,
        span: Span,
    ) -> Result<(), CompileError> {
        let unused = self.alloc_reg()?;
        match target_ty {
            CheckedTy::Vec(_) => {
                self.emit(
                    Op::CallMethod {
                        dst: unused,
                        receiver: col_ref,
                        receiver_kind: MethodReceiverKind::RefMut,
                        owner: "Vec".to_owned(),
                        method: "push".to_owned(),
                        type_args: Vec::new(),
                        args: vec![item_reg],
                    },
                    span,
                );
            }
            CheckedTy::String => match item_ty {
                CheckedTy::Char => {
                    self.emit(
                        Op::CallMethod {
                            dst: unused,
                            receiver: col_ref,
                            receiver_kind: MethodReceiverKind::RefMut,
                            owner: "String".to_owned(),
                            method: "push".to_owned(),
                            type_args: Vec::new(),
                            args: vec![item_reg],
                        },
                        span,
                    );
                }
                CheckedTy::String => {
                    let sref = self.alloc_reg()?;
                    self.emit(
                        Op::RefLocal {
                            dst: sref,
                            src: item_reg,
                            is_mut: false,
                        },
                        span,
                    );
                    let str_ref = self.alloc_reg()?;
                    self.emit(
                        Op::UnsizeRef {
                            dst: str_ref,
                            src: sref,
                            kind: UnsizeRefKind::DerefStr,
                        },
                        span,
                    );
                    self.emit(
                        Op::CallMethod {
                            dst: unused,
                            receiver: col_ref,
                            receiver_kind: MethodReceiverKind::RefMut,
                            owner: "String".to_owned(),
                            method: "push_str".to_owned(),
                            type_args: Vec::new(),
                            args: vec![str_ref],
                        },
                        span,
                    );
                }
                _ => {
                    self.emit(
                        Op::CallMethod {
                            dst: unused,
                            receiver: col_ref,
                            receiver_kind: MethodReceiverKind::RefMut,
                            owner: "String".to_owned(),
                            method: "push_str".to_owned(),
                            type_args: Vec::new(),
                            args: vec![item_reg],
                        },
                        span,
                    );
                }
            },
            CheckedTy::BTreeSet(_) | CheckedTy::HashSet(_) => {
                let owner = if matches!(target_ty, CheckedTy::BTreeSet(_)) {
                    "BTreeSet"
                } else {
                    "HashSet"
                };
                self.emit(
                    Op::CallMethod {
                        dst: unused,
                        receiver: col_ref,
                        receiver_kind: MethodReceiverKind::RefMut,
                        owner: owner.to_owned(),
                        method: "insert".to_owned(),
                        type_args: Vec::new(),
                        args: vec![item_reg],
                    },
                    span,
                );
            }
            CheckedTy::BTreeMap { .. } | CheckedTy::HashMap { .. } => {
                let owner = if matches!(target_ty, CheckedTy::BTreeMap { .. }) {
                    "BTreeMap"
                } else {
                    "HashMap"
                };
                let k = self.alloc_reg()?;
                self.emit(
                    Op::GetTupleField {
                        dst: k,
                        src: item_reg,
                        idx: 0,
                    },
                    span,
                );
                let v = self.alloc_reg()?;
                self.emit(
                    Op::GetTupleField {
                        dst: v,
                        src: item_reg,
                        idx: 1,
                    },
                    span,
                );
                self.emit(
                    Op::CallMethod {
                        dst: unused,
                        receiver: col_ref,
                        receiver_kind: MethodReceiverKind::RefMut,
                        owner: owner.to_owned(),
                        method: "insert".to_owned(),
                        type_args: Vec::new(),
                        args: vec![k, v],
                    },
                    span,
                );
            }
            other => {
                return Err(CompileError::new(
                    format!("unsupported collect container {other:?}"),
                    span,
                ));
            }
        }
        Ok(())
    }

    // ── Higher-order builtin method lowering ─────────────────────────────

    fn compile_option_unwrap_or_else(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        self.unmark_temp_drop(opt);
        let f_reg = self.compile_expr(f_expr)?;
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let else_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let dst = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst,
                src: opt,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        self.emit(
            Op::CallClosure {
                dst,
                closure: f_reg,
                args: Vec::new(),
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_option_unwrap_or_default(
        &mut self,
        receiver: &CheckedExpr,
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        self.unmark_temp_drop(opt);
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let else_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let dst = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst,
                src: opt,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        self.compile_default_value(ret_ty, dst, span)?;
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_option_map(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        self.unmark_temp_drop(opt);
        let f_reg = self.compile_expr(f_expr)?;
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let else_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let inner = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: inner,
                src: opt,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let mapped = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: mapped,
                closure: f_reg,
                args: vec![inner],
            },
            span,
        );
        let dst = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionSome,
                fields: vec![(None, mapped)],
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionNone,
                fields: Vec::new(),
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_option_and_then(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        self.unmark_temp_drop(opt);
        let f_reg = self.compile_expr(f_expr)?;
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let else_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let inner = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: inner,
                src: opt,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let dst = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst,
                closure: f_reg,
                args: vec![inner],
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionNone,
                fields: Vec::new(),
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_option_or_else(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        self.unmark_temp_drop(opt);
        let f_reg = self.compile_expr(f_expr)?;
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let else_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let dst = self.alloc_reg()?;
        self.emit(Op::Move { dst, src: opt }, span);
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        self.emit(
            Op::CallClosure {
                dst,
                closure: f_reg,
                args: Vec::new(),
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_option_ok_or_else(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        self.unmark_temp_drop(opt);
        let f_reg = self.compile_expr(f_expr)?;
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let else_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let inner = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: inner,
                src: opt,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let dst = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::ResultOk,
                fields: vec![(None, inner)],
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        let err = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: err,
                closure: f_reg,
                args: Vec::new(),
            },
            span,
        );
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::ResultErr,
                fields: vec![(None, err)],
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_option_filter(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let opt = self.compile_expr(receiver)?;
        let f_reg = self.compile_expr(f_expr)?;
        let dst = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionNone,
                fields: Vec::new(),
            },
            span,
        );
        let is_some = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_some,
                src: opt,
                kind: BuiltinVariantKind::OptionSome,
            },
            span,
        );
        let none_jmp = self.emit_jump_if_false_placeholder(is_some, span);
        let inner = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: inner,
                src: opt,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let inner_ref = self.alloc_reg()?;
        self.emit(
            Op::RefLocal {
                dst: inner_ref,
                src: inner,
                is_mut: false,
            },
            span,
        );
        let keep = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: keep,
                closure: f_reg,
                args: vec![inner_ref],
            },
            span,
        );
        let fail_jmp = self.emit_jump_if_false_placeholder(keep, span);
        self.emit(
            Op::ClearMoved {
                base: opt,
                field_idx: 0,
                dyn_idx: None,
            },
            span,
        );
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionSome,
                fields: vec![(None, inner)],
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(none_jmp, end_pc);
        self.patch_jump(fail_jmp, end_pc);
        Ok(dst)
    }

    fn compile_result_unwrap_or_else(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let res = self.compile_expr(receiver)?;
        self.unmark_temp_drop(res);
        let f_reg = self.compile_expr(f_expr)?;
        let is_ok = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_ok,
                src: res,
                kind: BuiltinVariantKind::ResultOk,
            },
            span,
        );
        let err_jmp = self.emit_jump_if_false_placeholder(is_ok, span);
        let dst = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst,
                src: res,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let err_pc = self.current_pc();
        self.patch_jump(err_jmp, err_pc);
        let err_val = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: err_val,
                src: res,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        self.emit(
            Op::CallClosure {
                dst,
                closure: f_reg,
                args: vec![err_val],
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_result_unwrap_or_default(
        &mut self,
        receiver: &CheckedExpr,
        ret_ty: &CheckedTy,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let res = self.compile_expr(receiver)?;
        let is_ok = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_ok,
                src: res,
                kind: BuiltinVariantKind::ResultOk,
            },
            span,
        );
        let err_jmp = self.emit_jump_if_false_placeholder(is_ok, span);
        let dst = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst,
                src: res,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        self.emit(
            Op::ClearMoved {
                base: res,
                field_idx: 0,
                dyn_idx: None,
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let err_pc = self.current_pc();
        self.patch_jump(err_jmp, err_pc);
        self.compile_default_value(ret_ty, dst, span)?;
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_result_map(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let res = self.compile_expr(receiver)?;
        self.unmark_temp_drop(res);
        let f_reg = self.compile_expr(f_expr)?;
        let is_ok = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_ok,
                src: res,
                kind: BuiltinVariantKind::ResultOk,
            },
            span,
        );
        let err_jmp = self.emit_jump_if_false_placeholder(is_ok, span);
        let inner = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: inner,
                src: res,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let mapped = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: mapped,
                closure: f_reg,
                args: vec![inner],
            },
            span,
        );
        let dst = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::ResultOk,
                fields: vec![(None, mapped)],
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let err_pc = self.current_pc();
        self.patch_jump(err_jmp, err_pc);
        self.emit(Op::Move { dst, src: res }, span);
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_result_map_err(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let res = self.compile_expr(receiver)?;
        self.unmark_temp_drop(res);
        let f_reg = self.compile_expr(f_expr)?;
        let is_ok = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_ok,
                src: res,
                kind: BuiltinVariantKind::ResultOk,
            },
            span,
        );
        let err_jmp = self.emit_jump_if_false_placeholder(is_ok, span);
        let dst = self.alloc_reg()?;
        self.emit(Op::Move { dst, src: res }, span);
        let end_jmp = self.emit_jump_placeholder(span);
        let err_pc = self.current_pc();
        self.patch_jump(err_jmp, err_pc);
        let err_val = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: err_val,
                src: res,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let mapped = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: mapped,
                closure: f_reg,
                args: vec![err_val],
            },
            span,
        );
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::ResultErr,
                fields: vec![(None, mapped)],
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_result_and_then(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let res = self.compile_expr(receiver)?;
        self.unmark_temp_drop(res);
        let f_reg = self.compile_expr(f_expr)?;
        let is_ok = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_ok,
                src: res,
                kind: BuiltinVariantKind::ResultOk,
            },
            span,
        );
        let err_jmp = self.emit_jump_if_false_placeholder(is_ok, span);
        let inner = self.alloc_reg()?;
        self.emit(
            Op::GetBuiltinField {
                dst: inner,
                src: res,
                field_idx: 0,
                field_name: None,
            },
            span,
        );
        let dst = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst,
                closure: f_reg,
                args: vec![inner],
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let err_pc = self.current_pc();
        self.patch_jump(err_jmp, err_pc);
        self.emit(Op::Move { dst, src: res }, span);
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_bool_then(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let cond = self.compile_expr(receiver)?;
        let f_reg = self.compile_expr(f_expr)?;
        let else_jmp = self.emit_jump_if_false_placeholder(cond, span);
        let val = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: val,
                closure: f_reg,
                args: Vec::new(),
            },
            span,
        );
        let dst = self.alloc_reg()?;
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionSome,
                fields: vec![(None, val)],
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        self.emit(
            Op::MakeBuiltinVariant {
                dst,
                kind: BuiltinVariantKind::OptionNone,
                fields: Vec::new(),
            },
            span,
        );
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_ordering_then_with(
        &mut self,
        receiver: &CheckedExpr,
        f_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let ord = self.compile_expr(receiver)?;
        let f_reg = self.compile_expr(f_expr)?;
        let is_eq = self.alloc_reg()?;
        self.emit(
            Op::TestBuiltinVariant {
                dst_bool: is_eq,
                src: ord,
                kind: BuiltinVariantKind::OrderingEqual,
            },
            span,
        );
        let ne_jmp = self.emit_jump_if_false_placeholder(is_eq, span);
        let dst = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst,
                closure: f_reg,
                args: Vec::new(),
            },
            span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let ne_pc = self.current_pc();
        self.patch_jump(ne_jmp, ne_pc);
        self.emit(Op::Move { dst, src: ord }, span);
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_vec_retain(
        &mut self,
        receiver: &CheckedExpr,
        pred_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let vec_ref = self.compile_expr(receiver)?;
        let pred = self.compile_expr(pred_expr)?;
        let slice_ref = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst: slice_ref,
                receiver: vec_ref,
                receiver_kind: MethodReceiverKind::RefMut,
                owner: "Vec".to_owned(),
                method: "as_mut_slice".to_owned(),
                type_args: Vec::new(),
                args: Vec::new(),
            },
            span,
        );
        let len_reg = self.alloc_reg()?;
        self.emit(
            Op::SliceLen {
                dst_usize: len_reg,
                src: slice_ref,
            },
            span,
        );
        let read_idx = self.alloc_reg()?;
        self.emit(
            Op::LoadInt {
                dst: read_idx,
                val: 0,
                ty: ScalarTy::Usize,
            },
            span,
        );
        let write_idx = self.alloc_reg()?;
        self.emit(
            Op::LoadInt {
                dst: write_idx,
                val: 0,
                ty: ScalarTy::Usize,
            },
            span,
        );
        let one = self.alloc_reg()?;
        self.emit(
            Op::LoadInt {
                dst: one,
                val: 1,
                ty: ScalarTy::Usize,
            },
            span,
        );

        let loop_head = self.current_pc();
        let cond = self.alloc_reg()?;
        self.emit(
            Op::Binary {
                dst: cond,
                op: BinOp::Lt,
                lhs: read_idx,
                rhs: len_reg,
                ty: ScalarTy::Usize,
            },
            span,
        );
        let exit_jmp = self.emit_jump_if_false_placeholder(cond, span);
        let elem_ref = self.alloc_reg()?;
        self.emit(
            Op::RefIndex {
                dst: elem_ref,
                base: vec_ref,
                idx: read_idx,
                kind: IndexKind::Vec,
                is_mut: false,
            },
            span,
        );
        let keep = self.alloc_reg()?;
        self.emit(
            Op::CallClosure {
                dst: keep,
                closure: pred,
                args: vec![elem_ref],
            },
            span,
        );
        let skip_keep_jmp = self.emit_jump_if_false_placeholder(keep, span);
        let need_swap = self.alloc_reg()?;
        self.emit(
            Op::Binary {
                dst: need_swap,
                op: BinOp::Ne,
                lhs: write_idx,
                rhs: read_idx,
                ty: ScalarTy::Usize,
            },
            span,
        );
        let skip_swap_jmp = self.emit_jump_if_false_placeholder(need_swap, span);
        let swap_unused = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst: swap_unused,
                receiver: slice_ref,
                receiver_kind: MethodReceiverKind::RefMut,
                owner: "Slice".to_owned(),
                method: "swap".to_owned(),
                type_args: Vec::new(),
                args: vec![write_idx, read_idx],
            },
            span,
        );
        let after_swap_pc = self.current_pc();
        self.patch_jump(skip_swap_jmp, after_swap_pc);
        self.emit(
            Op::Binary {
                dst: write_idx,
                op: BinOp::Add,
                lhs: write_idx,
                rhs: one,
                ty: ScalarTy::Usize,
            },
            span,
        );
        let after_keep_pc = self.current_pc();
        self.patch_jump(skip_keep_jmp, after_keep_pc);
        self.emit(
            Op::Binary {
                dst: read_idx,
                op: BinOp::Add,
                lhs: read_idx,
                rhs: one,
                ty: ScalarTy::Usize,
            },
            span,
        );
        self.emit(Op::Jump(loop_head), span);

        let exit_pc = self.current_pc();
        self.patch_jump(exit_jmp, exit_pc);
        let dst = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst,
                receiver: vec_ref,
                receiver_kind: MethodReceiverKind::RefMut,
                owner: "Vec".to_owned(),
                method: "truncate".to_owned(),
                type_args: Vec::new(),
                args: vec![write_idx],
            },
            span,
        );
        Ok(dst)
    }

    fn compile_vec_extend(
        &mut self,
        receiver: &CheckedExpr,
        iter_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let vec_ref = self.compile_expr(receiver)?;
        let (iter_reg, _) = self.ensure_iter_expr(iter_expr)?;
        let loop_head = self.current_pc();
        let item = self.alloc_reg()?;
        let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
        let push_unused = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst: push_unused,
                receiver: vec_ref,
                receiver_kind: MethodReceiverKind::RefMut,
                owner: "Vec".to_owned(),
                method: "push".to_owned(),
                type_args: Vec::new(),
                args: vec![item],
            },
            span,
        );
        self.emit(Op::Jump(loop_head), span);
        let exit_pc = self.current_pc();
        self.patch_jump(exit_jmp, exit_pc);
        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        Ok(dst)
    }

    fn compile_map_extend(
        &mut self,
        owner: &str,
        receiver: &CheckedExpr,
        iter_expr: &CheckedExpr,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let map_ref = self.compile_expr(receiver)?;
        let (iter_reg, _) = self.ensure_iter_expr(iter_expr)?;
        let loop_head = self.current_pc();
        let item = self.alloc_reg()?;
        let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);
        let k = self.alloc_reg()?;
        self.emit(
            Op::GetTupleField {
                dst: k,
                src: item,
                idx: 0,
            },
            span,
        );
        let v = self.alloc_reg()?;
        self.emit(
            Op::GetTupleField {
                dst: v,
                src: item,
                idx: 1,
            },
            span,
        );
        let ins_unused = self.alloc_reg()?;
        self.emit(
            Op::CallMethod {
                dst: ins_unused,
                receiver: map_ref,
                receiver_kind: MethodReceiverKind::RefMut,
                owner: owner.to_owned(),
                method: "insert".to_owned(),
                type_args: Vec::new(),
                args: vec![k, v],
            },
            span,
        );
        self.emit(Op::Jump(loop_head), span);
        let exit_pc = self.current_pc();
        self.patch_jump(exit_jmp, exit_pc);
        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        Ok(dst)
    }

    // ── Control flow ─────────────────────────────────────────────────────

    fn compile_cond_clauses(
        &mut self,
        cond: &CheckedExpr,
    ) -> Result<(Vec<u32>, PendingCleanups), CompileError> {
        let mut clauses = Vec::new();
        flatten_and_clauses(cond, &mut clauses);
        let mut direct_fails = Vec::new();
        let mut pending_cleanups: PendingCleanups = Vec::new();
        let mut committed_regs: Vec<(Reg, Span)> = Vec::new();

        for clause in clauses {
            match &clause.kind {
                CheckedExprKind::Let { pat, scrutinee } => {
                    self.push_temp_frame();
                    let (scrut_reg, is_peeled, origin) =
                        self.compile_scrutinee_expr(scrutinee, pat)?;
                    let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);
                    let mut pat_fails = Vec::new();
                    let mut bindings = Vec::new();
                    let canonical = BTreeMap::new();
                    self.compile_pat_inner(
                        pat,
                        &scrut,
                        &canonical,
                        &mut pat_fails,
                        &mut bindings,
                        false,
                    )?;
                    let scrut_frame = self.stmt_temp_drops.pop().unwrap_or_default();
                    if !pat_fails.is_empty() {
                        if committed_regs.is_empty() && scrut_frame.is_empty() {
                            direct_fails.extend(pat_fails);
                        } else {
                            let mut drops = committed_regs.clone();
                            drops.extend(scrut_frame.iter().copied());
                            pending_cleanups.push((pat_fails, drops));
                        }
                    }
                    let prev_scope_len = self.drop_scopes.last().map_or(0, Vec::len);
                    self.commit_bindings(&bindings, clause.span, true)?;
                    if let Some(scope) = self.drop_scopes.last() {
                        for &r in &scope[prev_scope_len..] {
                            committed_regs.push((r, clause.span));
                        }
                    }
                    for &(reg, tspan) in scrut_frame.iter().rev() {
                        self.emit(Op::DropVal { src: reg }, tspan);
                    }
                }
                _ => {
                    self.push_temp_frame();
                    let b_reg = self.compile_expr(clause)?;
                    self.emit_temp_drops_for_top_frame();
                    let j = self.emit_jump_if_false_placeholder(b_reg, clause.span);
                    if committed_regs.is_empty() {
                        direct_fails.push(j);
                    } else {
                        pending_cleanups.push((vec![j], committed_regs.clone()));
                    }
                }
            }
        }
        Ok((direct_fails, pending_cleanups))
    }

    fn emit_pending_cleanups(
        &mut self,
        pending_cleanups: PendingCleanups,
        fail_target_jumps: &mut Vec<u32>,
        span: Span,
    ) {
        for (patches, drops) in pending_cleanups {
            if patches.is_empty() {
                continue;
            }
            if drops.is_empty() {
                fail_target_jumps.extend(patches);
            } else {
                let pc = self.current_pc();
                self.patch_all(patches, pc);
                for &(reg, tspan) in drops.iter().rev() {
                    self.emit(Op::DropVal { src: reg }, tspan);
                }
                fail_target_jumps.push(self.emit_jump_placeholder(span));
            }
        }
    }

    fn compile_if(
        &mut self,
        cond: &CheckedExpr,
        then_branch: &CheckedBlock,
        else_branch: Option<&CheckedExpr>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        if expr_contains_let(cond) {
            let dst = self.alloc_reg()?;
            self.push_drop_scope();
            let (mut else_patches, pending_cleanups) = self.compile_cond_clauses(cond)?;
            let then_reg = self.compile_block(then_branch)?;
            self.pop_drop_scope(then_branch.span);
            self.emit(
                Op::Move {
                    dst,
                    src: then_reg,
                },
                then_branch.span,
            );
            let end_jmp = self.emit_jump_placeholder(span);
            self.emit_pending_cleanups(pending_cleanups, &mut else_patches, span);
            let else_pc = self.current_pc();
            self.patch_all(else_patches, else_pc);
            if let Some(eb) = else_branch {
                self.push_temp_frame();
                let else_reg = self.compile_expr(eb)?;
                self.unmark_temp_drop(else_reg);
                self.emit(
                    Op::Move {
                        dst,
                        src: else_reg,
                    },
                    eb.span,
                );
                self.emit_temp_drops_for_top_frame();
            } else {
                self.emit(Op::LoadUnit { dst }, span);
            }
            let end_pc = self.current_pc();
            self.patch_jump(end_jmp, end_pc);
            return Ok(dst);
        }
        let dst = self.alloc_reg()?;
        self.push_temp_frame();
        let cond_reg = self.compile_expr(cond)?;
        self.emit_temp_drops_for_top_frame();
        let else_jmp = self.emit_jump_if_false_placeholder(cond_reg, span);
        let then_reg = self.compile_block(then_branch)?;
        self.emit(
            Op::Move {
                dst,
                src: then_reg,
            },
            then_branch.span,
        );
        let end_jmp = self.emit_jump_placeholder(span);
        let else_pc = self.current_pc();
        self.patch_jump(else_jmp, else_pc);
        if let Some(eb) = else_branch {
            self.push_temp_frame();
            let else_reg = self.compile_expr(eb)?;
            self.unmark_temp_drop(else_reg);
            self.emit(
                Op::Move {
                    dst,
                    src: else_reg,
                },
                eb.span,
            );
            self.emit_temp_drops_for_top_frame();
        } else {
            self.emit(Op::LoadUnit { dst }, span);
        }
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_if_let(
        &mut self,
        pat: &CheckedPat,
        scrutinee: &CheckedExpr,
        then_branch: &CheckedBlock,
        else_branch: Option<&CheckedExpr>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        self.push_temp_frame();
        let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(scrutinee, pat)?;
        let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);
        let mut fail_patches = Vec::new();
        let mut bindings = Vec::new();
        let canonical = BTreeMap::new();
        self.compile_pat_inner(
            pat,
            &scrut,
            &canonical,
            &mut fail_patches,
            &mut bindings,
            false,
        )?;
        self.push_drop_scope();
        self.commit_bindings(&bindings, span, true)?;
        let then_reg = self.compile_block(then_branch)?;
        self.pop_drop_scope(then_branch.span);
        let scrut_frame = self.stmt_temp_drops.pop().unwrap_or_default();
        for &(reg, tspan) in scrut_frame.iter().rev() {
            self.emit(Op::DropVal { src: reg }, tspan);
        }
        self.emit(
            Op::Move {
                dst,
                src: then_reg,
            },
            then_branch.span,
        );
        let end_jmp = self.emit_jump_placeholder(span);

        let else_pc = self.current_pc();
        self.patch_all(fail_patches, else_pc);
        for &(reg, tspan) in scrut_frame.iter().rev() {
            self.emit(Op::DropVal { src: reg }, tspan);
        }
        if let Some(eb) = else_branch {
            self.push_temp_frame();
            let else_reg = self.compile_expr(eb)?;
            self.unmark_temp_drop(else_reg);
            self.emit(
                Op::Move {
                    dst,
                    src: else_reg,
                },
                eb.span,
            );
            self.emit_temp_drops_for_top_frame();
        } else {
            self.emit(Op::LoadUnit { dst }, span);
        }
        let end_pc = self.current_pc();
        self.patch_jump(end_jmp, end_pc);
        Ok(dst)
    }

    fn compile_match(
        &mut self,
        scrutinee: &CheckedExpr,
        arms: &[CheckedMatchArm],
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        self.push_temp_frame();
        // Inspect all arms to see if any arm requires taking a reference to an lvalue scrutinee.
        let need_outer_ref = arms.iter().find_map(|a| pat_needs_outer_ref(&a.pat));
        let explicit_ref_binding_on_ref = matches!(scrutinee.ty, CheckedTy::Ref { .. })
            && arms.iter().any(|a| {
                matches!(
                    a.pat.kind,
                    CheckedPatKind::Binding {
                        by_ref: Some(_),
                        ..
                    }
                )
            });
        let (scrut_reg, is_peeled, origin) = if matches!(scrutinee.ty, CheckedTy::Ref { .. }) {
            if explicit_ref_binding_on_ref {
                let req_mut = need_outer_ref.unwrap_or(false);
                (
                    self.compile_place_ref(scrutinee, req_mut, scrutinee.span)?,
                    Some(req_mut),
                    None,
                )
            } else {
                (self.compile_borrow_expr(scrutinee)?, None, None)
            }
        } else if let Some(req_mut) = need_outer_ref {
            let (r, orig) = self.compile_owned_place_ref(scrutinee, req_mut, scrutinee.span)?;
            (r, Some(req_mut), orig)
        } else if let CheckedExprKind::Var(vid) = &scrutinee.kind {
            let var_reg = self.ensure_var_reg(*vid)?;
            (
                self.compile_borrow_expr(scrutinee)?,
                None,
                Some(MoveOrigin::RootVar(var_reg)),
            )
        } else {
            let r = self.compile_expr(scrutinee)?;
            (r, None, Some(MoveOrigin::RootTemp(r)))
        };
        let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);

        let mut end_jumps = Vec::with_capacity(arms.len());
        let mut prev_fail_patches: Vec<u32> = Vec::new();

        for arm in arms {
            let arm_start = self.current_pc();
            self.patch_all(std::mem::take(&mut prev_fail_patches), arm_start);

            let mut fail_patches = Vec::new();
            let mut bindings = Vec::new();
            let canonical = BTreeMap::new();
            let has_guard = arm.guard.is_some();
            self.push_drop_scope();
            self.compile_pat_inner(
                &arm.pat,
                &scrut,
                &canonical,
                &mut fail_patches,
                &mut bindings,
                has_guard,
            )?;
            self.commit_bindings(&bindings, arm.span, !has_guard)?;

            let mut guard_cleanups = Vec::new();
            if let Some(guard) = &arm.guard {
                if expr_contains_let(guard) {
                    let (guard_fails, pending) = self.compile_cond_clauses(guard)?;
                    guard_cleanups = pending;
                    for p in guard_fails {
                        guard_cleanups.push((vec![p], Vec::new()));
                    }
                    self.commit_deferred_clears(&bindings, arm.span)?;
                } else {
                    self.push_temp_frame();
                    let g_reg = self.compile_expr(guard)?;
                    self.emit_temp_drops_for_top_frame();
                    let g_fail = self.emit_jump_if_false_placeholder(g_reg, guard.span);
                    fail_patches.push(g_fail);
                    self.commit_deferred_clears(&bindings, arm.span)?;
                }
            }

            self.push_temp_frame();
            let body_reg = self.compile_expr(&arm.body)?;
            self.unmark_temp_drop(body_reg);
            self.emit(
                Op::Move {
                    dst,
                    src: body_reg,
                },
                arm.body.span,
            );
            self.emit_temp_drops_for_top_frame();
            self.pop_drop_scope(arm.span);
            end_jumps.push(self.emit_jump_placeholder(arm.span));
            self.emit_pending_cleanups(guard_cleanups, &mut fail_patches, arm.span);
            prev_fail_patches = fail_patches;
        }

        let exhaust_fail_pc = self.current_pc();
        self.patch_all(prev_fail_patches, exhaust_fail_pc);
        self.emit(
            Op::Panic {
                kind: PanicKind::Unreachable,
                msg: None,
            },
            span,
        );

        let end_pc = self.current_pc();
        self.patch_all(end_jumps, end_pc);
        self.emit_temp_drops_for_top_frame();
        Ok(dst)
    }

    fn compile_loop(
        &mut self,
        label: Option<String>,
        body: &CheckedBlock,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        let loop_head = self.current_pc();
        self.control_stack.push(ControlTarget {
            label,
            kind: TargetKind::Loop,
            break_dst: Some(dst),
            break_patches: Vec::new(),
            continue_target: Some(loop_head),
            continue_patches: Vec::new(),
            drop_scope_depth: self.drop_scopes.len(),
            temp_frame_depth: self.stmt_temp_drops.len(),
        });
        let _ = self.compile_block(body)?;
        self.emit(Op::Jump(loop_head), span);
        let target = self
            .control_stack
            .pop()
            .expect("control stack balanced");
        self.patch_all(target.continue_patches, loop_head);
        let end_pc = self.current_pc();
        self.patch_all(target.break_patches, end_pc);
        Ok(dst)
    }

    fn compile_while(
        &mut self,
        label: Option<String>,
        cond: &CheckedExpr,
        body: &CheckedBlock,
        span: Span,
    ) -> Result<Reg, CompileError> {
        if expr_contains_let(cond) {
            let dst = self.alloc_reg()?;
            self.emit(Op::LoadUnit { dst }, span);
            let loop_head = self.current_pc();
            self.control_stack.push(ControlTarget {
                label,
                kind: TargetKind::Loop,
                break_dst: Some(dst),
                break_patches: Vec::new(),
                continue_target: Some(loop_head),
                continue_patches: Vec::new(),
                drop_scope_depth: self.drop_scopes.len(),
                temp_frame_depth: self.stmt_temp_drops.len(),
            });
            self.push_drop_scope();
            let (mut exit_patches, pending_cleanups) = self.compile_cond_clauses(cond)?;
            let _ = self.compile_block(body)?;
            self.pop_drop_scope(body.span);
            self.emit(Op::Jump(loop_head), span);
            let target = self
                .control_stack
                .pop()
                .expect("control stack balanced");
            self.patch_all(target.continue_patches, loop_head);
            self.emit_pending_cleanups(pending_cleanups, &mut exit_patches, span);
            let end_pc = self.current_pc();
            self.patch_all(exit_patches, end_pc);
            self.patch_all(target.break_patches, end_pc);
            return Ok(dst);
        }
        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        let loop_head = self.current_pc();
        self.control_stack.push(ControlTarget {
            label,
            kind: TargetKind::Loop,
            break_dst: Some(dst),
            break_patches: Vec::new(),
            continue_target: Some(loop_head),
            continue_patches: Vec::new(),
            drop_scope_depth: self.drop_scopes.len(),
            temp_frame_depth: self.stmt_temp_drops.len(),
        });
        self.push_temp_frame();
        let cond_reg = self.compile_expr(cond)?;
        self.emit_temp_drops_for_top_frame();
        let exit_jmp = self.emit_jump_if_false_placeholder(cond_reg, span);
        let _ = self.compile_block(body)?;
        self.emit(Op::Jump(loop_head), span);
        let target = self
            .control_stack
            .pop()
            .expect("control stack balanced");
        self.patch_all(target.continue_patches, loop_head);
        let end_pc = self.current_pc();
        self.patch_jump(exit_jmp, end_pc);
        self.patch_all(target.break_patches, end_pc);
        Ok(dst)
    }

    fn compile_while_let(
        &mut self,
        label: Option<String>,
        pat: &CheckedPat,
        scrutinee: &CheckedExpr,
        body: &CheckedBlock,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        let loop_head = self.current_pc();
        self.control_stack.push(ControlTarget {
            label,
            kind: TargetKind::Loop,
            break_dst: Some(dst),
            break_patches: Vec::new(),
            continue_target: Some(loop_head),
            continue_patches: Vec::new(),
            drop_scope_depth: self.drop_scopes.len(),
            temp_frame_depth: self.stmt_temp_drops.len(),
        });
        self.push_temp_frame();
        let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(scrutinee, pat)?;
        let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);
        let mut fail_patches = Vec::new();
        let mut bindings = Vec::new();
        let canonical = BTreeMap::new();
        self.compile_pat_inner(
            pat,
            &scrut,
            &canonical,
            &mut fail_patches,
            &mut bindings,
            false,
        )?;
        self.push_drop_scope();
        self.commit_bindings(&bindings, span, true)?;
        let _ = self.compile_block(body)?;
        self.pop_drop_scope(body.span);
        let scrut_frame = self.stmt_temp_drops.pop().unwrap_or_default();
        for &(reg, tspan) in scrut_frame.iter().rev() {
            self.emit(Op::DropVal { src: reg }, tspan);
        }
        self.emit(Op::Jump(loop_head), span);
        let target = self
            .control_stack
            .pop()
            .expect("control stack balanced");
        self.patch_all(target.continue_patches, loop_head);
        let fail_pc = self.current_pc();
        self.patch_all(fail_patches, fail_pc);
        for &(reg, tspan) in scrut_frame.iter().rev() {
            self.emit(Op::DropVal { src: reg }, tspan);
        }
        let end_pc = self.current_pc();
        self.patch_all(target.break_patches, end_pc);
        Ok(dst)
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_for_int_range(
        &mut self,
        label: Option<String>,
        pat: &CheckedPat,
        start_expr: &CheckedExpr,
        end_expr: &CheckedExpr,
        inclusive: bool,
        elem_ty: ScalarTy,
        item_ty: &CheckedTy,
        body: &CheckedBlock,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        self.push_drop_scope();
        self.push_temp_frame();
        let start_val = self.compile_expr(start_expr)?;
        let cur = self.alloc_reg()?;
        self.emit(Op::Copy { dst: cur, src: start_val }, span);
        let end_val = self.compile_expr(end_expr)?;
        let end_reg = self.alloc_reg()?;
        self.emit(Op::Copy { dst: end_reg, src: end_val }, span);
        self.emit_temp_drops_for_top_frame();

        let one = self.alloc_reg()?;
        self.emit(
            Op::LoadInt {
                dst: one,
                val: 1,
                ty: elem_ty,
            },
            span,
        );

        let empty_init_jmp = if inclusive {
            let init_cond = self.alloc_reg()?;
            self.emit(
                Op::Binary {
                    dst: init_cond,
                    op: BinOp::Le,
                    lhs: cur,
                    rhs: end_reg,
                    ty: elem_ty,
                },
                span,
            );
            Some(self.emit_jump_if_false_placeholder(init_cond, span))
        } else {
            None
        };

        let loop_head = self.current_pc();
        self.control_stack.push(ControlTarget {
            label,
            kind: TargetKind::Loop,
            break_dst: Some(dst),
            break_patches: Vec::new(),
            continue_target: None,
            continue_patches: Vec::new(),
            drop_scope_depth: self.drop_scopes.len(),
            temp_frame_depth: self.stmt_temp_drops.len(),
        });

        let exit_jmp = if !inclusive {
            let cond = self.alloc_reg()?;
            self.emit(
                Op::Binary {
                    dst: cond,
                    op: BinOp::Lt,
                    lhs: cur,
                    rhs: end_reg,
                    ty: elem_ty,
                },
                span,
            );
            Some(self.emit_jump_if_false_placeholder(cond, span))
        } else {
            None
        };

        self.push_drop_scope();
        self.push_temp_frame();
        let mut pat_fails = Vec::new();
        match &pat.kind {
            CheckedPatKind::Wildcard => {}
            CheckedPatKind::Binding {
                var_id,
                by_ref: None,
                subpat: None,
                ..
            } => {
                let vreg = self.ensure_var_reg(*var_id)?;
                self.emit(Op::Copy { dst: vreg, src: cur }, pat.span);
            }
            _ => {
                let item = self.alloc_reg()?;
                self.emit(Op::Copy { dst: item, src: cur }, span);
                let scrut =
                    make_scrutinee(&item, item_ty, None, Some(MoveOrigin::RootTemp(item)));
                self.compile_irrefutable_pat(pat, &scrut, &mut pat_fails)?;
            }
        }
        self.emit_temp_drops_for_top_frame();
        self.compile_block_discard(body)?;
        self.pop_drop_scope(body.span);

        let step_pc = self.current_pc();
        let target = self.control_stack.pop().expect("control stack balanced");
        self.patch_all(target.continue_patches, step_pc);

        let inclusive_done_jmp = if inclusive {
            let has_next = self.alloc_reg()?;
            self.emit(
                Op::Binary {
                    dst: has_next,
                    op: BinOp::Lt,
                    lhs: cur,
                    rhs: end_reg,
                    ty: elem_ty,
                },
                span,
            );
            Some(self.emit_jump_if_false_placeholder(has_next, span))
        } else {
            None
        };

        self.emit(
            Op::Binary {
                dst: cur,
                op: BinOp::Add,
                lhs: cur,
                rhs: one,
                ty: elem_ty,
            },
            span,
        );
        self.emit(Op::Jump(loop_head), span);

        let end_pc = self.current_pc();
        if let Some(j) = empty_init_jmp {
            self.patch_jump(j, end_pc);
        }
        if let Some(j) = exit_jmp {
            self.patch_jump(j, end_pc);
        }
        if let Some(j) = inclusive_done_jmp {
            self.patch_jump(j, end_pc);
        }
        self.patch_all(pat_fails, end_pc);
        self.patch_all(target.break_patches, end_pc);
        self.pop_drop_scope(span);
        Ok(dst)
    }

    fn compile_for(
        &mut self,
        label: Option<String>,
        pat: &CheckedPat,
        iter_expr: &CheckedExpr,
        body: &CheckedBlock,
        span: Span,
    ) -> Result<Reg, CompileError> {
        if let CheckedExprKind::Range {
            start: Some(start_expr),
            end: Some(end_expr),
            inclusive,
        } = &iter_expr.kind
            && let Some((elem_ty, item_ty)) = match &iter_expr.ty {
                CheckedTy::Range(inner) | CheckedTy::RangeInclusive(inner) => {
                    ScalarTy::from_checked_ty(inner)
                        .filter(|t| t.is_integer())
                        .map(|t| (t, inner.as_ref()))
                }
                _ => None,
            }
        {
            return self.compile_for_int_range(
                label,
                pat,
                start_expr,
                end_expr,
                *inclusive,
                elem_ty,
                item_ty,
                body,
                span,
            );
        }

        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        self.push_drop_scope();
        self.push_temp_frame();
        let (iter_reg, item_ty) = self.ensure_iter_expr(iter_expr)?;
        self.unmark_temp_drop(iter_reg);
        self.emit_temp_drops_for_top_frame();
        if self.ty_needs_drop(&iter_expr.ty)
            && let Some(scope) = self.drop_scopes.last_mut()
            && !scope.contains(&iter_reg)
        {
            scope.push(iter_reg);
        }

        let loop_head = self.current_pc();
        self.control_stack.push(ControlTarget {
            label,
            kind: TargetKind::Loop,
            break_dst: Some(dst),
            break_patches: Vec::new(),
            continue_target: Some(loop_head),
            continue_patches: Vec::new(),
            drop_scope_depth: self.drop_scopes.len(),
            temp_frame_depth: self.stmt_temp_drops.len(),
        });

        let item = self.alloc_reg()?;
        let exit_jmp = self.emit_iter_next_jump_placeholder(item, iter_reg, span);

        self.push_drop_scope();
        self.push_temp_frame();
        self.record_temp_drop(item, &item_ty, span);
        let scrut = make_scrutinee(&item, &item_ty, None, Some(MoveOrigin::RootTemp(item)));
        let mut pat_fails = Vec::new();
        self.compile_irrefutable_pat(pat, &scrut, &mut pat_fails)?;
        self.emit_temp_drops_for_top_frame();
        self.compile_block_discard(body)?;
        self.pop_drop_scope(body.span);
        self.emit(Op::Jump(loop_head), span);

        let target = self
            .control_stack
            .pop()
            .expect("control stack balanced");
        self.patch_all(target.continue_patches, loop_head);
        let end_pc = self.current_pc();
        self.patch_jump(exit_jmp, end_pc);
        self.patch_all(pat_fails, end_pc);
        self.patch_all(target.break_patches, end_pc);
        self.pop_drop_scope(span);
        Ok(dst)
    }

    fn find_break_target_idx(&self, label: Option<&str>) -> Option<usize> {
        if let Some(lbl) = label {
            self.control_stack
                .iter()
                .rposition(|t| t.label.as_deref() == Some(lbl))
        } else {
            self.control_stack
                .iter()
                .rposition(|t| t.kind == TargetKind::Loop)
        }
    }

    fn find_continue_target_idx(&self, label: Option<&str>) -> Option<usize> {
        if let Some(lbl) = label {
            self.control_stack
                .iter()
                .rposition(|t| t.kind == TargetKind::Loop && t.label.as_deref() == Some(lbl))
        } else {
            self.control_stack
                .iter()
                .rposition(|t| t.kind == TargetKind::Loop)
        }
    }

    fn compile_break(
        &mut self,
        label: Option<&str>,
        value: Option<&CheckedExpr>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let val_reg = match value {
            Some(v) => {
                let r = self.compile_expr(v)?;
                self.unmark_temp_drop(r);
                Some(r)
            }
            None => None,
        };
        let target_idx = self.find_break_target_idx(label).ok_or_else(|| {
            CompileError::new("`break` target not found during compilation", span)
        })?;
        let drop_scope_depth = self.control_stack[target_idx].drop_scope_depth;
        let temp_frame_depth = self.control_stack[target_idx].temp_frame_depth;
        if let Some(break_dst) = self.control_stack[target_idx].break_dst {
            if let Some(vr) = val_reg {
                self.emit(
                    Op::Move {
                        dst: break_dst,
                        src: vr,
                    },
                    span,
                );
            } else {
                self.emit(Op::LoadUnit { dst: break_dst }, span);
            }
        }
        self.emit_drops_from_depth(drop_scope_depth, temp_frame_depth, None, span);
        let j = self.emit_jump_placeholder(span);
        self.control_stack[target_idx].break_patches.push(j);
        self.alloc_reg()
    }

    fn compile_continue(&mut self, label: Option<&str>, span: Span) -> Result<Reg, CompileError> {
        let target_idx = self.find_continue_target_idx(label).ok_or_else(|| {
            CompileError::new("`continue` target not found during compilation", span)
        })?;
        let drop_scope_depth = self.control_stack[target_idx].drop_scope_depth;
        let temp_frame_depth = self.control_stack[target_idx].temp_frame_depth;
        self.emit_drops_from_depth(drop_scope_depth, temp_frame_depth, None, span);
        if let Some(pc) = self.control_stack[target_idx].continue_target {
            self.emit(Op::Jump(pc), span);
        } else {
            let j = self.emit_jump_placeholder(span);
            self.control_stack[target_idx].continue_patches.push(j);
        }
        self.alloc_reg()
    }

    // ── Formatting & Macros ──────────────────────────────────────────────

    fn compile_format_to_reg(
        &mut self,
        template: &CheckedFormatTemplate,
        args: &[CheckedFormatArg],
        span: Span,
    ) -> Result<Reg, CompileError> {
        let mut arg_regs = Vec::with_capacity(args.len());
        for a in args {
            let r = self.compile_borrow_expr(&a.expr)?;
            arg_regs.push((r, a.spec.clone()));
        }
        let dst = self.alloc_reg()?;
        self.emit(
            Op::Format {
                dst,
                template: template.clone(),
                args: arg_regs,
            },
            span,
        );
        Ok(dst)
    }

    fn compile_format_call(
        &mut self,
        kind: FormatMacroKind,
        writer: Option<&CheckedExpr>,
        template: &CheckedFormatTemplate,
        args: &[CheckedFormatArg],
        span: Span,
    ) -> Result<Reg, CompileError> {
        let mut effective_tpl = template.clone();
        if matches!(
            kind,
            FormatMacroKind::Println | FormatMacroKind::Eprintln | FormatMacroKind::Writeln
        ) {
            effective_tpl.raw.push('\n');
            effective_tpl
                .segments
                .push(FormatSegment::Literal("\n".to_owned()));
        }

        match kind {
            FormatMacroKind::Format => self.compile_format_to_reg(&effective_tpl, args, span),
            FormatMacroKind::Println | FormatMacroKind::Eprintln | FormatMacroKind::Print => {
                let text = self.compile_format_to_reg(&effective_tpl, args, span)?;
                self.emit(
                    Op::Output {
                        is_err: kind == FormatMacroKind::Eprintln,
                        text,
                    },
                    span,
                );
                let dst = self.alloc_reg()?;
                self.emit(Op::LoadUnit { dst }, span);
                Ok(dst)
            }
            FormatMacroKind::Write | FormatMacroKind::Writeln => {
                let writer_expr = writer.ok_or_else(|| {
                    CompileError::new("write!/writeln! missing writer expression", span)
                })?;
                let writer_reg = self.compile_expr(writer_expr)?;
                let formatted = self.compile_format_to_reg(&effective_tpl, args, span)?;
                let formatted_ref = self.alloc_reg()?;
                self.emit(
                    Op::RefLocal {
                        dst: formatted_ref,
                        src: formatted,
                        is_mut: false,
                    },
                    span,
                );
                let str_ref = self.alloc_reg()?;
                self.emit(
                    Op::UnsizeRef {
                        dst: str_ref,
                        src: formatted_ref,
                        kind: UnsizeRefKind::DerefStr,
                    },
                    span,
                );
                let is_fmt_writer = matches!(
                    &writer_expr.ty,
                    CheckedTy::Ref { inner, .. } if matches!(inner.as_ref(), CheckedTy::FmtFormatter)
                );
                if is_fmt_writer {
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::CallMethod {
                            dst,
                            receiver: writer_reg,
                            receiver_kind: MethodReceiverKind::RefMut,
                            owner: "Formatter".to_owned(),
                            method: "write_str".to_owned(),
                            type_args: Vec::new(),
                            args: vec![str_ref],
                        },
                        span,
                    );
                    Ok(dst)
                } else {
                    let unused = self.alloc_reg()?;
                    self.emit(
                        Op::CallMethod {
                            dst: unused,
                            receiver: writer_reg,
                            receiver_kind: MethodReceiverKind::RefMut,
                            owner: "String".to_owned(),
                            method: "push_str".to_owned(),
                            type_args: Vec::new(),
                            args: vec![str_ref],
                        },
                        span,
                    );
                    let unit = self.alloc_reg()?;
                    self.emit(Op::LoadUnit { dst: unit }, span);
                    let dst = self.alloc_reg()?;
                    self.emit(
                        Op::MakeBuiltinVariant {
                            dst,
                            kind: BuiltinVariantKind::ResultOk,
                            fields: vec![(None, unit)],
                        },
                        span,
                    );
                    Ok(dst)
                }
            }
        }
    }

    fn compile_matches_macro(
        &mut self,
        scrutinee: &CheckedExpr,
        pat: &CheckedPat,
        guard: Option<&CheckedExpr>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        let dst = self.alloc_reg()?;
        self.push_temp_frame();
        let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(scrutinee, pat)?;
        let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);
        let mut fail_patches = Vec::new();
        let mut bindings = Vec::new();
        let canonical = BTreeMap::new();
        let has_guard = guard.is_some();
        self.compile_pat_inner(
            pat,
            &scrut,
            &canonical,
            &mut fail_patches,
            &mut bindings,
            has_guard,
        )?;
        self.push_drop_scope();
        self.commit_bindings(&bindings, span, !has_guard)?;
        if let Some(g) = guard {
            self.push_temp_frame();
            let g_reg = self.compile_expr(g)?;
            self.emit_temp_drops_for_top_frame();
            fail_patches.push(self.emit_jump_if_false_placeholder(g_reg, g.span));
            self.commit_deferred_clears(&bindings, span)?;
        }
        self.pop_drop_scope(span);
        self.emit(Op::LoadBool { dst, val: true }, span);
        let done_jmp = self.emit_jump_placeholder(span);
        let fail_pc = self.current_pc();
        self.patch_all(fail_patches, fail_pc);
        self.emit(Op::LoadBool { dst, val: false }, span);
        let end_pc = self.current_pc();
        self.patch_jump(done_jmp, end_pc);
        self.emit_temp_drops_for_top_frame();
        Ok(dst)
    }

    fn compile_assert_matches(
        &mut self,
        scrutinee: &CheckedExpr,
        pat: &CheckedPat,
        guard: Option<&CheckedExpr>,
        pat_text: &str,
        message: Option<&(CheckedFormatTemplate, Vec<CheckedFormatArg>)>,
        span: Span,
    ) -> Result<Reg, CompileError> {
        self.push_temp_frame();
        let (scrut_reg, is_peeled, origin) = self.compile_scrutinee_expr(scrutinee, pat)?;
        let scrut = make_scrutinee(&scrut_reg, &scrutinee.ty, is_peeled, origin);
        let mut fail_patches = Vec::new();
        let mut bindings = Vec::new();
        let canonical = BTreeMap::new();
        let has_guard = guard.is_some();
        self.compile_pat_inner(
            pat,
            &scrut,
            &canonical,
            &mut fail_patches,
            &mut bindings,
            has_guard,
        )?;
        self.push_drop_scope();
        self.commit_bindings(&bindings, span, !has_guard)?;
        if let Some(g) = guard {
            self.push_temp_frame();
            let g_reg = self.compile_expr(g)?;
            self.emit_temp_drops_for_top_frame();
            fail_patches.push(self.emit_jump_if_false_placeholder(g_reg, g.span));
            self.commit_deferred_clears(&bindings, span)?;
        }
        self.pop_drop_scope(span);
        let scrut_frame = self.stmt_temp_drops.pop().unwrap_or_default();
        for &(reg, tspan) in scrut_frame.iter().rev() {
            self.emit(Op::DropVal { src: reg }, tspan);
        }
        let ok_jmp = self.emit_jump_placeholder(span);

        let fail_pc = self.current_pc();
        self.patch_all(fail_patches, fail_pc);
        self.push_temp_frame();
        let debug_spec = FormatSpec {
            mode: FormatMode::Debug,
            raw_spec: String::new(),
        };
        let msg_reg = if let Some((tpl, args)) = message {
            let custom_reg = self.compile_format_to_reg(tpl, args, span)?;
            let display_spec = FormatSpec {
                mode: FormatMode::Display,
                raw_spec: String::new(),
            };
            let formatted = self.alloc_reg()?;
            let fmt_tpl = CheckedFormatTemplate {
                raw: String::new(),
                segments: vec![
                    FormatSegment::Literal("assertion `left matches right` failed: ".to_owned()),
                    FormatSegment::Placeholder {
                        arg_index: 0,
                        spec: display_spec.clone(),
                    },
                    FormatSegment::Literal("\n  left: ".to_owned()),
                    FormatSegment::Placeholder {
                        arg_index: 1,
                        spec: debug_spec.clone(),
                    },
                    FormatSegment::Literal(format!("\n right: {pat_text}")),
                ],
            };
            self.emit(
                Op::Format {
                    dst: formatted,
                    template: fmt_tpl,
                    args: vec![(custom_reg, display_spec), (scrut_reg, debug_spec)],
                },
                span,
            );
            formatted
        } else {
            let formatted = self.alloc_reg()?;
            let fmt_tpl = CheckedFormatTemplate {
                raw: String::new(),
                segments: vec![
                    FormatSegment::Literal(
                        "assertion `left matches right` failed\n  left: ".to_owned(),
                    ),
                    FormatSegment::Placeholder {
                        arg_index: 0,
                        spec: debug_spec.clone(),
                    },
                    FormatSegment::Literal(format!("\n right: {pat_text}")),
                ],
            };
            self.emit(
                Op::Format {
                    dst: formatted,
                    template: fmt_tpl,
                    args: vec![(scrut_reg, debug_spec)],
                },
                span,
            );
            formatted
        };
        self.emit_temp_drops_for_top_frame();
        for &(reg, tspan) in scrut_frame.iter().rev() {
            self.emit(Op::DropVal { src: reg }, tspan);
        }
        self.emit(
            Op::Panic {
                kind: PanicKind::Panic,
                msg: Some(msg_reg),
            },
            span,
        );

        let end_pc = self.current_pc();
        self.patch_jump(ok_jmp, end_pc);
        let dst = self.alloc_reg()?;
        self.emit(Op::LoadUnit { dst }, span);
        Ok(dst)
    }

    // ── Pattern Matching ─────────────────────────────────────────────────

    fn compile_irrefutable_pat(
        &mut self,
        pat: &CheckedPat,
        scrut: &Scrutinee<'_>,
        fail_patches: &mut Vec<u32>,
    ) -> Result<(), CompileError> {
        let mut bindings = Vec::new();
        let canonical = BTreeMap::new();
        self.compile_pat_inner(pat, scrut, &canonical, fail_patches, &mut bindings, false)?;
        self.commit_bindings(&bindings, pat.span, true)
    }

    fn commit_bindings(
        &mut self,
        bindings: &[PatBinding],
        span: Span,
        emit_clears: bool,
    ) -> Result<(), CompileError> {
        for b in bindings {
            let dst = self.ensure_var_reg(b.var_id)?;
            if b.guard_flag.is_none() {
                self.emit(
                    Op::Assign {
                        dst,
                        src: b.bound_reg,
                    },
                    span,
                );
            }
            if emit_clears {
                let bind_ty = self
                    .local_tys
                    .get(&b.var_id)
                    .cloned()
                    .unwrap_or_else(|| b.binding_ty.clone());
                self.register_drop_local(dst, &bind_ty);
                if !self.is_copy(&bind_ty)
                    && let Some(origin) = b.origin
                {
                    if let Some(flag_reg) = b.guard_flag {
                        let skip_jmp = self.emit_jump_if_false_placeholder(flag_reg, span);
                        self.emit_clear_move_origins(&[origin], span);
                        let next_pc = self.current_pc();
                        self.patch_jump(skip_jmp, next_pc);
                    } else {
                        self.emit_clear_move_origins(&[origin], span);
                    }
                }
            }
        }
        Ok(())
    }

    fn commit_deferred_clears(
        &mut self,
        bindings: &[PatBinding],
        span: Span,
    ) -> Result<(), CompileError> {
        for b in bindings {
            let dst = self.ensure_var_reg(b.var_id)?;
            let bind_ty = self
                .local_tys
                .get(&b.var_id)
                .cloned()
                .unwrap_or_else(|| b.binding_ty.clone());
            self.register_drop_local(dst, &bind_ty);
            if !self.is_copy(&bind_ty)
                && let Some(origin) = b.origin
            {
                if let Some(flag_reg) = b.guard_flag {
                    let skip_jmp = self.emit_jump_if_false_placeholder(flag_reg, span);
                    self.emit_clear_move_origins(&[origin], span);
                    let next_pc = self.current_pc();
                    self.patch_jump(skip_jmp, next_pc);
                } else {
                    self.emit_clear_move_origins(&[origin], span);
                }
            }
        }
        Ok(())
    }

    fn compile_pat_inner(
        &mut self,
        pat: &CheckedPat,
        scrut: &Scrutinee<'_>,
        canonical: &BTreeMap<String, VarId>,
        fail_patches: &mut Vec<u32>,
        bindings: &mut Vec<PatBinding>,
        defer_clears: bool,
    ) -> Result<(), CompileError> {
        let span = pat.span;
        match &pat.kind {
            CheckedPatKind::Wildcard | CheckedPatKind::Rest => Ok(()),
            CheckedPatKind::Binding {
                var_id,
                name,
                by_ref,
                subpat,
                ..
            } => {
                let target_vid = canonical.get(name).copied().unwrap_or(*var_id);
                if let Some(sp) = subpat {
                    self.compile_pat_inner(sp, scrut, canonical, fail_patches, bindings, defer_clears)?;
                }
                let bound_reg = self.alloc_reg()?;
                let mut move_origin = None;
                match (by_ref, scrut) {
                    (Some(req_mut), Scrutinee::PeeledPlace { reg, is_mut, .. }) => {
                        if *is_mut == *req_mut {
                            self.emit(
                                Op::Copy {
                                    dst: bound_reg,
                                    src: *reg,
                                },
                                span,
                            );
                        } else {
                            self.emit(
                                Op::RefDeref {
                                    dst: bound_reg,
                                    ptr_reg: *reg,
                                    is_mut: *req_mut,
                                },
                                span,
                            );
                        }
                    }
                    (Some(req_mut), Scrutinee::Direct { reg, ty, .. }) => {
                        if let CheckedTy::Ref { is_mut, .. } = ty {
                            // Under match ergonomics (e.g. `x @ Some(y)` on `&Option<T>`),
                            // `reg` is already `&Option<T>`, so bind it as a reference.
                            if *is_mut == *req_mut {
                                self.emit(
                                    Op::Copy {
                                        dst: bound_reg,
                                        src: *reg,
                                    },
                                    span,
                                );
                            } else {
                                self.emit(
                                    Op::RefDeref {
                                        dst: bound_reg,
                                        ptr_reg: *reg,
                                        is_mut: *req_mut,
                                    },
                                    span,
                                );
                            }
                        } else {
                            self.emit(
                                Op::RefLocal {
                                    dst: bound_reg,
                                    src: *reg,
                                    is_mut: *req_mut,
                                },
                                span,
                            );
                        }
                    }
                    (None, Scrutinee::PeeledPlace { reg, origin, .. }) => {
                        self.emit(
                            Op::DerefRead {
                                dst: bound_reg,
                                ptr_reg: *reg,
                            },
                            span,
                        );
                        move_origin = *origin;
                    }
                    (None, Scrutinee::Direct { reg, ty, origin }) => {
                        if defer_clears || subpat.is_some() || self.is_copy(ty) {
                            self.emit(
                                Op::Copy {
                                    dst: bound_reg,
                                    src: *reg,
                                },
                                span,
                            );
                        } else {
                            self.emit(
                                Op::Move {
                                    dst: bound_reg,
                                    src: *reg,
                                },
                                span,
                            );
                        }
                        move_origin = *origin;
                    }
                }
                bindings.push(PatBinding {
                    var_id: target_vid,
                    bound_reg,
                    origin: move_origin,
                    binding_ty: pat.ty.clone(),
                    guard_flag: None,
                });
                Ok(())
            }
            CheckedPatKind::Lit { lit } => {
                let src_reg = self.scrutinee_val_reg(scrut, span)?;
                let eq = self.alloc_reg()?;
                self.emit(
                    Op::EqConst {
                        dst_bool: eq,
                        src: src_reg,
                        lit: lit.clone(),
                    },
                    span,
                );
                fail_patches.push(self.emit_jump_if_false_placeholder(eq, span));
                Ok(())
            }
            CheckedPatKind::Range {
                start,
                end,
                inclusive,
            } => {
                let val_reg = self.scrutinee_val_reg(scrut, span)?;
                let start_reg = match start.as_deref() {
                    Some(p) => self.compile_range_pat_bound(p)?,
                    None => None,
                };
                let end_reg = match end.as_deref() {
                    Some(p) => self.compile_range_pat_bound(p)?,
                    None => None,
                };
                let in_range = self.alloc_reg()?;
                self.emit(
                    Op::RangeContains {
                        dst_bool: in_range,
                        start: start_reg,
                        end: end_reg,
                        inclusive: *inclusive,
                        val: val_reg,
                    },
                    span,
                );
                fail_patches.push(self.emit_jump_if_false_placeholder(in_range, span));
                Ok(())
            }
            CheckedPatKind::Ref {
                is_mut: pat_mut,
                pat: inner,
            } => {
                let _ = pat_mut;
                match scrut {
                    Scrutinee::Direct { reg, ty, .. } => {
                        if let CheckedTy::Ref {
                            is_mut,
                            inner: inner_ty,
                        } = ty
                        {
                            if pat_wants_ref_scrutinee(inner) {
                                let next_scrut = Scrutinee::PeeledPlace {
                                    reg: *reg,
                                    is_mut: *is_mut,
                                    inner_ty,
                                    owned: false,
                                    origin: None,
                                };
                                self.compile_pat_inner(
                                    inner,
                                    &next_scrut,
                                    canonical,
                                    fail_patches,
                                    bindings,
                                    defer_clears,
                                )
                            } else {
                                let deref_reg = self.alloc_reg()?;
                                self.emit(
                                    Op::DerefRead {
                                        dst: deref_reg,
                                        ptr_reg: *reg,
                                    },
                                    span,
                                );
                                let next_scrut = Scrutinee::Direct {
                                    reg: deref_reg,
                                    ty: inner_ty,
                                    origin: None,
                                };
                                self.compile_pat_inner(
                                    inner,
                                    &next_scrut,
                                    canonical,
                                    fail_patches,
                                    bindings,
                                    defer_clears,
                                )
                            }
                        } else {
                            let next_scrut = Scrutinee::Direct {
                                reg: *reg,
                                ty,
                                origin: scrutinee_origin(scrut),
                            };
                            self.compile_pat_inner(
                                inner,
                                &next_scrut,
                                canonical,
                                fail_patches,
                                bindings,
                                defer_clears,
                            )
                        }
                    }
                    Scrutinee::PeeledPlace {
                        reg,
                        is_mut,
                        inner_ty,
                        owned,
                        origin,
                    } => {
                        if matches!(inner_ty, CheckedTy::Ref { .. }) {
                            let next_reg = self.alloc_reg()?;
                            self.emit(
                                Op::DerefRead {
                                    dst: next_reg,
                                    ptr_reg: *reg,
                                },
                                span,
                            );
                            if let CheckedTy::Ref {
                                is_mut: next_mut,
                                inner: next_inner,
                            } = inner_ty
                            {
                                if pat_wants_ref_scrutinee(inner) {
                                    let next_scrut = Scrutinee::PeeledPlace {
                                        reg: next_reg,
                                        is_mut: *next_mut,
                                        inner_ty: next_inner,
                                        owned: false,
                                        origin: None,
                                    };
                                    return self.compile_pat_inner(
                                        inner,
                                        &next_scrut,
                                        canonical,
                                        fail_patches,
                                        bindings,
                                        defer_clears,
                                    );
                                }
                                let deref2 = self.alloc_reg()?;
                                self.emit(
                                    Op::DerefRead {
                                        dst: deref2,
                                        ptr_reg: next_reg,
                                    },
                                    span,
                                );
                                let next_scrut = Scrutinee::Direct {
                                    reg: deref2,
                                    ty: next_inner,
                                    origin: None,
                                };
                                return self.compile_pat_inner(
                                    inner,
                                    &next_scrut,
                                    canonical,
                                    fail_patches,
                                    bindings,
                                    defer_clears,
                                );
                            }
                        }
                        if pat_wants_ref_scrutinee(inner) {
                            let next_scrut = Scrutinee::PeeledPlace {
                                reg: *reg,
                                is_mut: *is_mut,
                                inner_ty,
                                owned: *owned,
                                origin: *origin,
                            };
                            self.compile_pat_inner(
                                inner,
                                &next_scrut,
                                canonical,
                                fail_patches,
                                bindings,
                                defer_clears,
                            )
                        } else {
                            let deref_reg = self.alloc_reg()?;
                            self.emit(
                                Op::DerefRead {
                                    dst: deref_reg,
                                    ptr_reg: *reg,
                                },
                                span,
                            );
                            let next_scrut = Scrutinee::Direct {
                                reg: deref_reg,
                                ty: inner_ty,
                                origin: *origin,
                            };
                            self.compile_pat_inner(
                                inner,
                                &next_scrut,
                                canonical,
                                fail_patches,
                                bindings,
                                defer_clears,
                            )
                        }
                    }
                }
            }
            CheckedPatKind::Tuple(elems) => {
                let peeled = self.peel_scrutinee_refs(scrut, span)?;
                let elem_tys = match scrutinee_inner_ty(&peeled) {
                    CheckedTy::Tuple(ts) => ts.as_slice(),
                    _ => &[],
                };
                for (idx, subpat) in elems.iter().enumerate() {
                    let ety = elem_tys.get(idx).unwrap_or(&subpat.ty);
                    let child = self.extract_tuple_elem(&peeled, idx, ety, subpat)?;
                    self.compile_pat_inner(
                        subpat,
                        &child,
                        canonical,
                        fail_patches,
                        bindings,
                        defer_clears,
                    )?;
                }
                Ok(())
            }
            CheckedPatKind::Struct {
                struct_id, fields, ..
            } => {
                let peeled = self.peel_scrutinee_refs(scrut, span)?;
                let sdef = self.prog.checked.structs.get(struct_id.0);
                for (field_idx, subpat) in fields {
                    let (fname, fty) = match sdef.map(|s| &s.kind) {
                        Some(CheckedStructKind::Named(fs)) => fs
                            .get(*field_idx)
                            .map(|f| (f.name.clone(), &f.ty))
                            .unwrap_or_else(|| (field_idx.to_string(), &subpat.ty)),
                        Some(CheckedStructKind::Tuple(ts)) => {
                            (field_idx.to_string(), ts.get(*field_idx).unwrap_or(&subpat.ty))
                        }
                        _ => (field_idx.to_string(), &subpat.ty),
                    };
                    let child =
                        self.extract_struct_field(&peeled, *field_idx, &fname, fty, subpat)?;
                    self.compile_pat_inner(
                        subpat,
                        &child,
                        canonical,
                        fail_patches,
                        bindings,
                        defer_clears,
                    )?;
                }
                Ok(())
            }
            CheckedPatKind::CapStruct { fields, .. } => {
                let peeled = self.peel_scrutinee_refs(scrut, span)?;
                for (fname, subpat) in fields {
                    let child = self.extract_cap_field(&peeled, fname, subpat)?;
                    self.compile_pat_inner(
                        subpat,
                        &child,
                        canonical,
                        fail_patches,
                        bindings,
                        defer_clears,
                    )?;
                }
                Ok(())
            }
            CheckedPatKind::EnumVariant {
                enum_id,
                variant_idx,
                fields,
                ..
            } => {
                let peeled = self.peel_scrutinee_refs(scrut, span)?;
                let src_reg = scrutinee_raw_reg(&peeled);
                let is_var = self.alloc_reg()?;
                self.emit(
                    Op::TestEnumVariant {
                        dst_bool: is_var,
                        src: src_reg,
                        enum_id: enum_id.0 as u32,
                        variant_idx: *variant_idx,
                    },
                    span,
                );
                fail_patches.push(self.emit_jump_if_false_placeholder(is_var, span));
                let vkind = self
                    .prog
                    .checked
                    .enums
                    .get(enum_id.0)
                    .and_then(|e| e.variants.get(*variant_idx))
                    .map(|v| &v.kind);
                for (field_idx, subpat) in fields {
                    let fty = match vkind {
                        Some(CheckedStructKind::Named(fs)) => {
                            fs.get(*field_idx).map(|f| &f.ty).unwrap_or(&subpat.ty)
                        }
                        Some(CheckedStructKind::Tuple(ts)) => {
                            ts.get(*field_idx).unwrap_or(&subpat.ty)
                        }
                        _ => &subpat.ty,
                    };
                    let child = self.extract_variant_field(&peeled, *field_idx, fty, subpat)?;
                    self.compile_pat_inner(
                        subpat,
                        &child,
                        canonical,
                        fail_patches,
                        bindings,
                        defer_clears,
                    )?;
                }
                Ok(())
            }
            CheckedPatKind::BuiltinVariant { kind, fields, .. } => {
                let peeled = self.peel_scrutinee_refs(scrut, span)?;
                let src_reg = scrutinee_raw_reg(&peeled);
                let is_var = self.alloc_reg()?;
                self.emit(
                    Op::TestBuiltinVariant {
                        dst_bool: is_var,
                        src: src_reg,
                        kind: kind.clone(),
                    },
                    span,
                );
                fail_patches.push(self.emit_jump_if_false_placeholder(is_var, span));
                let payload_tys = builtin_variant_field_tys(scrutinee_inner_ty(&peeled));
                for (idx, (fname, subpat)) in fields.iter().enumerate() {
                    let fty = payload_tys.get(idx).unwrap_or(&subpat.ty);
                    let child = self.extract_builtin_field(
                        &peeled,
                        idx,
                        fname.as_deref(),
                        fty,
                        subpat,
                    )?;
                    self.compile_pat_inner(
                        subpat,
                        &child,
                        canonical,
                        fail_patches,
                        bindings,
                        defer_clears,
                    )?;
                }
                Ok(())
            }
            CheckedPatKind::Slice(elems) => {
                let peeled = self.peel_scrutinee_refs(scrut, span)?;
                let src_reg = scrutinee_raw_reg(&peeled);
                let elem_ty = match scrutinee_inner_ty(&peeled) {
                    CheckedTy::Slice(t) | CheckedTy::Vec(t) | CheckedTy::Array { elem: t, .. } => {
                        t.as_ref()
                    }
                    _ => &pat.ty,
                };
                let rest_pos = elems.iter().position(is_rest_pat);
                let len_reg = self.alloc_reg()?;
                self.emit(
                    Op::SliceLen {
                        dst_usize: len_reg,
                        src: src_reg,
                    },
                    span,
                );

                match rest_pos {
                    None => {
                        let exp_len = self.alloc_reg()?;
                        self.emit(
                            Op::LoadInt {
                                dst: exp_len,
                                val: elems.len() as i128,
                                ty: ScalarTy::Usize,
                            },
                            span,
                        );
                        let eq = self.alloc_reg()?;
                        self.emit(
                            Op::Binary {
                                dst: eq,
                                op: BinOp::Eq,
                                lhs: len_reg,
                                rhs: exp_len,
                                ty: ScalarTy::Usize,
                            },
                            span,
                        );
                        fail_patches.push(self.emit_jump_if_false_placeholder(eq, span));
                        for (idx, subpat) in elems.iter().enumerate() {
                            let child =
                                self.extract_slice_elem_const(&peeled, idx, elem_ty, subpat)?;
                            self.compile_pat_inner(
                                subpat,
                                &child,
                                canonical,
                                fail_patches,
                                bindings,
                                defer_clears,
                            )?;
                        }
                    }
                    Some(rpos) => {
                        let before = &elems[..rpos];
                        let after = &elems[rpos + 1..];
                        let min_len = before.len() + after.len();
                        let min_reg = self.alloc_reg()?;
                        self.emit(
                            Op::LoadInt {
                                dst: min_reg,
                                val: min_len as i128,
                                ty: ScalarTy::Usize,
                            },
                            span,
                        );
                        let ge = self.alloc_reg()?;
                        self.emit(
                            Op::Binary {
                                dst: ge,
                                op: BinOp::Ge,
                                lhs: len_reg,
                                rhs: min_reg,
                                ty: ScalarTy::Usize,
                            },
                            span,
                        );
                        fail_patches.push(self.emit_jump_if_false_placeholder(ge, span));

                        for (idx, subpat) in before.iter().enumerate() {
                            let child =
                                self.extract_slice_elem_const(&peeled, idx, elem_ty, subpat)?;
                            self.compile_pat_inner(
                                subpat,
                                &child,
                                canonical,
                                fail_patches,
                                bindings,
                                defer_clears,
                            )?;
                        }

                        // Handle `rest @ ..` binding if present
                        if let CheckedPatKind::Binding {
                            var_id,
                            name,
                            by_ref,
                            ..
                        } = &elems[rpos].kind
                        {
                            let target_vid = canonical.get(name).copied().unwrap_or(*var_id);
                            let start_r = self.alloc_reg()?;
                            self.emit(
                                Op::LoadInt {
                                    dst: start_r,
                                    val: before.len() as i128,
                                    ty: ScalarTy::Usize,
                                },
                                span,
                            );
                            let after_len_r = self.alloc_reg()?;
                            self.emit(
                                Op::LoadInt {
                                    dst: after_len_r,
                                    val: after.len() as i128,
                                    ty: ScalarTy::Usize,
                                },
                                span,
                            );
                            let end_r = self.alloc_reg()?;
                            self.emit(
                                Op::Binary {
                                    dst: end_r,
                                    op: BinOp::Sub,
                                    lhs: len_reg,
                                    rhs: after_len_r,
                                    ty: ScalarTy::Usize,
                                },
                                span,
                            );
                            let rng_r = self.alloc_reg()?;
                            self.emit(
                                Op::MakeRange {
                                    dst: rng_r,
                                    start: Some(start_r),
                                    end: Some(end_r),
                                    inclusive: false,
                                },
                                span,
                            );
                            let sub_r = self.alloc_reg()?;
                            match &peeled {
                                Scrutinee::PeeledPlace { reg, is_mut, .. } => {
                                    let req_mut = by_ref.unwrap_or(*is_mut);
                                    self.emit(
                                        Op::RefIndex {
                                            dst: sub_r,
                                            base: *reg,
                                            idx: rng_r,
                                            kind: IndexKind::SliceRange,
                                            is_mut: req_mut,
                                        },
                                        span,
                                    );
                                }
                                Scrutinee::Direct { reg, .. } => {
                                    if let Some(req_mut) = by_ref {
                                        self.emit(
                                            Op::RefIndex {
                                                dst: sub_r,
                                                base: *reg,
                                                idx: rng_r,
                                                kind: IndexKind::SliceRange,
                                                is_mut: *req_mut,
                                            },
                                            span,
                                        );
                                    } else {
                                        self.emit(
                                            Op::ReadIndex {
                                                dst: sub_r,
                                                base: *reg,
                                                idx: rng_r,
                                                kind: IndexKind::SliceRange,
                                            },
                                            span,
                                        );
                                    }
                                }
                            }
                            bindings.push(PatBinding {
                                var_id: target_vid,
                                bound_reg: sub_r,
                                origin: None,
                                binding_ty: elems[rpos].ty.clone(),
                                guard_flag: None,
                            });
                        }

                        for (j, subpat) in after.iter().enumerate() {
                            let offset_from_end = after.len() - j;
                            let off_r = self.alloc_reg()?;
                            self.emit(
                                Op::LoadInt {
                                    dst: off_r,
                                    val: offset_from_end as i128,
                                    ty: ScalarTy::Usize,
                                },
                                span,
                            );
                            let dyn_idx = self.alloc_reg()?;
                            self.emit(
                                Op::Binary {
                                    dst: dyn_idx,
                                    op: BinOp::Sub,
                                    lhs: len_reg,
                                    rhs: off_r,
                                    ty: ScalarTy::Usize,
                                },
                                span,
                            );
                            let child =
                                self.extract_slice_elem_dyn(&peeled, dyn_idx, elem_ty, subpat)?;
                            self.compile_pat_inner(
                                subpat,
                                &child,
                                canonical,
                                fail_patches,
                                bindings,
                                defer_clears,
                            )?;
                        }
                    }
                }
                Ok(())
            }
            CheckedPatKind::Or(alts) => {
                if alts.is_empty() {
                    fail_patches.push(self.emit_jump_placeholder(span));
                    return Ok(());
                }
                // `tine_check` assigns distinct VarIds to each Or-alternative while the arm
                // body/guard uses the first alternative's VarIds. Canonicalize by binding name!
                let mut merged_canonical = canonical.clone();
                collect_pat_bindings_canonical(&alts[0], &mut merged_canonical);

                let mut alt_flags = Vec::with_capacity(alts.len());
                for alt in alts {
                    let flag_r = self.alloc_reg()?;
                    self.emit(
                        Op::LoadBool {
                            dst: flag_r,
                            val: false,
                        },
                        alt.span,
                    );
                    alt_flags.push(flag_r);
                }

                let mut matched_jumps = Vec::new();
                for (i, alt) in alts.iter().enumerate() {
                    let is_last = i + 1 == alts.len();
                    let mut alt_fails = Vec::new();
                    let mut alt_bindings = Vec::new();
                    self.compile_pat_inner(
                        alt,
                        scrut,
                        &merged_canonical,
                        if is_last {
                            fail_patches
                        } else {
                            &mut alt_fails
                        },
                        &mut alt_bindings,
                        true,
                    )?;
                    let flag_r = alt_flags[i];
                    self.emit(
                        Op::LoadBool {
                            dst: flag_r,
                            val: true,
                        },
                        alt.span,
                    );
                    self.commit_bindings(&alt_bindings, alt.span, false)?;
                    for mut b in alt_bindings {
                        b.guard_flag = match b.guard_flag {
                            Some(prev_flag) => {
                                let both = self.alloc_reg()?;
                                self.emit(Op::LoadBool { dst: both, val: false }, alt.span);
                                let skip = self.emit_jump_if_false_placeholder(flag_r, alt.span);
                                self.emit(
                                    Op::Copy {
                                        dst: both,
                                        src: prev_flag,
                                    },
                                    alt.span,
                                );
                                let done = self.current_pc();
                                self.patch_jump(skip, done);
                                Some(both)
                            }
                            None => Some(flag_r),
                        };
                        bindings.push(b);
                    }
                    let _ = defer_clears;
                    if !is_last {
                        matched_jumps.push(self.emit_jump_placeholder(alt.span));
                        let next_alt_pc = self.current_pc();
                        self.patch_all(alt_fails, next_alt_pc);
                    }
                }
                let done_pc = self.current_pc();
                self.patch_all(matched_jumps, done_pc);
                Ok(())
            }
        }
    }

    fn compile_range_pat_bound(&mut self, pat: &CheckedPat) -> Result<Option<Reg>, CompileError> {
        match &pat.kind {
            CheckedPatKind::Lit { lit } => Ok(Some(self.compile_lit(lit, pat.span)?)),
            CheckedPatKind::Wildcard => Ok(None),
            other => Err(CompileError::new(
                format!("unsupported range pattern bound {other:?}"),
                pat.span,
            )),
        }
    }

    fn scrutinee_val_reg(&mut self, scrut: &Scrutinee<'_>, span: Span) -> Result<Reg, CompileError> {
        match scrut {
            Scrutinee::Direct { reg, ty, .. } => {
                let mut cur_reg = *reg;
                let mut cur_ty = *ty;
                while let CheckedTy::Ref { inner, .. } = cur_ty {
                    if matches!(inner.as_ref(), CheckedTy::Str) {
                        break;
                    }
                    let next = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: next,
                            ptr_reg: cur_reg,
                        },
                        span,
                    );
                    cur_reg = next;
                    cur_ty = inner;
                }
                Ok(cur_reg)
            }
            Scrutinee::PeeledPlace { reg, inner_ty, .. } => {
                let mut cur_reg = *reg;
                let mut cur_ty = *inner_ty;
                while let CheckedTy::Ref { inner, .. } = cur_ty {
                    if matches!(inner.as_ref(), CheckedTy::Str) {
                        break;
                    }
                    let next = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: next,
                            ptr_reg: cur_reg,
                        },
                        span,
                    );
                    cur_reg = next;
                    cur_ty = inner;
                }
                Ok(cur_reg)
            }
        }
    }

    fn peel_scrutinee_refs<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        span: Span,
    ) -> Result<Scrutinee<'t>, CompileError> {
        match scrut {
            Scrutinee::Direct { reg, ty, origin } => {
                if let CheckedTy::Ref { is_mut, inner } = ty {
                    let mut cur_reg = *reg;
                    let mut cur_mut = *is_mut;
                    let mut cur_inner = inner.as_ref();
                    while let CheckedTy::Ref { is_mut: m, inner: next_inner } = cur_inner {
                        let next = self.alloc_reg()?;
                        self.emit(
                            Op::DerefRead {
                                dst: next,
                                ptr_reg: cur_reg,
                            },
                            span,
                        );
                        cur_reg = next;
                        cur_mut = *m;
                        cur_inner = next_inner.as_ref();
                    }
                    Ok(Scrutinee::PeeledPlace {
                        reg: cur_reg,
                        is_mut: cur_mut,
                        inner_ty: cur_inner,
                        owned: false,
                        origin: None,
                    })
                } else {
                    Ok(Scrutinee::Direct {
                        reg: *reg,
                        ty,
                        origin: *origin,
                    })
                }
            }
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                inner_ty,
                owned,
                origin,
            } => {
                let mut cur_reg = *reg;
                let mut cur_mut = *is_mut;
                let mut cur_inner = *inner_ty;
                let mut cur_owned = *owned;
                let mut cur_origin = *origin;
                while let CheckedTy::Ref { is_mut: m, inner } = cur_inner {
                    let next = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: next,
                            ptr_reg: cur_reg,
                        },
                        span,
                    );
                    cur_reg = next;
                    cur_mut = *m;
                    cur_inner = inner;
                    cur_owned = false;
                    cur_origin = None;
                }
                Ok(Scrutinee::PeeledPlace {
                    reg: cur_reg,
                    is_mut: cur_mut,
                    inner_ty: cur_inner,
                    owned: cur_owned,
                    origin: cur_origin,
                })
            }
        }
    }

    fn extract_tuple_elem<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        idx: usize,
        elem_ty: &'t CheckedTy,
        subpat: &CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        let dst = self.alloc_reg()?;
        match scrut {
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                owned,
                ..
            } if pat_wants_ref_scrutinee(subpat) => {
                self.emit(
                    Op::RefField {
                        dst,
                        base: *reg,
                        field_idx: Some(idx),
                        field_name: idx.to_string(),
                        is_mut: *is_mut,
                    },
                    span,
                );
                let origin = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    Some(MoveOrigin::ContainerSlot {
                        base: cval,
                        field_idx: idx as u32,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty: elem_ty,
                    owned: *owned,
                    origin,
                })
            }
            Scrutinee::PeeledPlace { reg, owned, .. } => {
                let (src_reg, origin) = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    (
                        cval,
                        Some(MoveOrigin::ContainerSlot {
                            base: cval,
                            field_idx: idx as u32,
                            dyn_idx: None,
                        }),
                    )
                } else {
                    (*reg, None)
                };
                self.emit(
                    Op::GetTupleField {
                        dst,
                        src: src_reg,
                        idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: elem_ty,
                    origin,
                })
            }
            Scrutinee::Direct { reg, .. } => {
                self.emit(
                    Op::GetTupleField {
                        dst,
                        src: *reg,
                        idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: elem_ty,
                    origin: Some(MoveOrigin::ContainerSlot {
                        base: *reg,
                        field_idx: idx as u32,
                        dyn_idx: None,
                    }),
                })
            }
        }
    }

    fn extract_struct_field<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        field_idx: usize,
        field_name: &str,
        field_ty: &'t CheckedTy,
        subpat: &CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        let dst = self.alloc_reg()?;
        match scrut {
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                owned,
                ..
            } if pat_wants_ref_scrutinee(subpat) => {
                self.emit(
                    Op::RefField {
                        dst,
                        base: *reg,
                        field_idx: Some(field_idx),
                        field_name: field_name.to_owned(),
                        is_mut: *is_mut,
                    },
                    span,
                );
                let origin = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    Some(MoveOrigin::ContainerSlot {
                        base: cval,
                        field_idx: field_idx as u32,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty: field_ty,
                    owned: *owned,
                    origin,
                })
            }
            Scrutinee::PeeledPlace { reg, owned, .. } => {
                let (src_reg, origin) = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    (
                        cval,
                        Some(MoveOrigin::ContainerSlot {
                            base: cval,
                            field_idx: field_idx as u32,
                            dyn_idx: None,
                        }),
                    )
                } else {
                    (*reg, None)
                };
                self.emit(
                    Op::GetStructField {
                        dst,
                        src: src_reg,
                        field_idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: field_ty,
                    origin,
                })
            }
            Scrutinee::Direct { reg, .. } => {
                self.emit(
                    Op::GetStructField {
                        dst,
                        src: *reg,
                        field_idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: field_ty,
                    origin: Some(MoveOrigin::ContainerSlot {
                        base: *reg,
                        field_idx: field_idx as u32,
                        dyn_idx: None,
                    }),
                })
            }
        }
    }

    fn extract_cap_field<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        field_name: &str,
        subpat: &'t CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        let dst = self.alloc_reg()?;
        match scrut {
            Scrutinee::PeeledPlace { reg, is_mut, .. } if pat_wants_ref_scrutinee(subpat) => {
                self.emit(
                    Op::RefField {
                        dst,
                        base: *reg,
                        field_idx: None,
                        field_name: field_name.to_owned(),
                        is_mut: *is_mut,
                    },
                    span,
                );
                let inner_ty = match &subpat.ty {
                    CheckedTy::Ref { inner, .. } => inner.as_ref(),
                    other => other,
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty,
                    owned: false,
                    origin: None,
                })
            }
            Scrutinee::PeeledPlace { reg, .. } | Scrutinee::Direct { reg, .. } => {
                self.emit(
                    Op::GetCapField {
                        dst,
                        src: *reg,
                        field_name: field_name.to_owned(),
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: &subpat.ty,
                    origin: None,
                })
            }
        }
    }

    fn extract_variant_field<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        field_idx: usize,
        field_ty: &'t CheckedTy,
        subpat: &CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        let dst = self.alloc_reg()?;
        match scrut {
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                owned,
                ..
            } if pat_wants_ref_scrutinee(subpat) => {
                self.emit(
                    Op::RefVariantField {
                        dst,
                        src: *reg,
                        field_idx,
                        is_mut: *is_mut,
                    },
                    span,
                );
                let origin = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    Some(MoveOrigin::ContainerSlot {
                        base: cval,
                        field_idx: field_idx as u32,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty: field_ty,
                    owned: *owned,
                    origin,
                })
            }
            Scrutinee::PeeledPlace { reg, owned, .. } => {
                let (src_reg, origin) = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    (
                        cval,
                        Some(MoveOrigin::ContainerSlot {
                            base: cval,
                            field_idx: field_idx as u32,
                            dyn_idx: None,
                        }),
                    )
                } else {
                    (*reg, None)
                };
                self.emit(
                    Op::GetVariantField {
                        dst,
                        src: src_reg,
                        field_idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: field_ty,
                    origin,
                })
            }
            Scrutinee::Direct { reg, .. } => {
                self.emit(
                    Op::GetVariantField {
                        dst,
                        src: *reg,
                        field_idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: field_ty,
                    origin: Some(MoveOrigin::ContainerSlot {
                        base: *reg,
                        field_idx: field_idx as u32,
                        dyn_idx: None,
                    }),
                })
            }
        }
    }

    fn extract_builtin_field<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        field_idx: usize,
        field_name: Option<&str>,
        field_ty: &'t CheckedTy,
        subpat: &CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        let dst = self.alloc_reg()?;
        match scrut {
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                owned,
                ..
            } if pat_wants_ref_scrutinee(subpat) => {
                self.emit(
                    Op::RefBuiltinField {
                        dst,
                        src: *reg,
                        field_idx,
                        field_name: field_name.map(str::to_owned),
                        is_mut: *is_mut,
                    },
                    span,
                );
                let origin = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    Some(MoveOrigin::ContainerSlot {
                        base: cval,
                        field_idx: field_idx as u32,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty: field_ty,
                    owned: *owned,
                    origin,
                })
            }
            Scrutinee::PeeledPlace { reg, owned, .. } => {
                let (src_reg, origin) = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    (
                        cval,
                        Some(MoveOrigin::ContainerSlot {
                            base: cval,
                            field_idx: field_idx as u32,
                            dyn_idx: None,
                        }),
                    )
                } else {
                    (*reg, None)
                };
                self.emit(
                    Op::GetBuiltinField {
                        dst,
                        src: src_reg,
                        field_idx,
                        field_name: field_name.map(str::to_owned),
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: field_ty,
                    origin,
                })
            }
            Scrutinee::Direct { reg, .. } => {
                self.emit(
                    Op::GetBuiltinField {
                        dst,
                        src: *reg,
                        field_idx,
                        field_name: field_name.map(str::to_owned),
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: field_ty,
                    origin: Some(MoveOrigin::ContainerSlot {
                        base: *reg,
                        field_idx: field_idx as u32,
                        dyn_idx: None,
                    }),
                })
            }
        }
    }

    fn extract_slice_elem_const<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        idx: usize,
        elem_ty: &'t CheckedTy,
        subpat: &CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        match scrut {
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                owned,
                ..
            } if pat_wants_ref_scrutinee(subpat) => {
                let idx_r = self.alloc_reg()?;
                self.emit(
                    Op::LoadInt {
                        dst: idx_r,
                        val: idx as i128,
                        ty: ScalarTy::Usize,
                    },
                    span,
                );
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::RefIndex {
                        dst,
                        base: *reg,
                        idx: idx_r,
                        kind: IndexKind::Slice,
                        is_mut: *is_mut,
                    },
                    span,
                );
                let origin = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    Some(MoveOrigin::ContainerSlot {
                        base: cval,
                        field_idx: idx as u32,
                        dyn_idx: None,
                    })
                } else {
                    None
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty: elem_ty,
                    owned: *owned,
                    origin,
                })
            }
            Scrutinee::PeeledPlace { reg, owned, .. } => {
                let (src_reg, origin) = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    (
                        cval,
                        Some(MoveOrigin::ContainerSlot {
                            base: cval,
                            field_idx: idx as u32,
                            dyn_idx: None,
                        }),
                    )
                } else {
                    (*reg, None)
                };
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::SliceGet {
                        dst,
                        src: src_reg,
                        idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: elem_ty,
                    origin,
                })
            }
            Scrutinee::Direct { reg, .. } => {
                let dst = self.alloc_reg()?;
                self.emit(
                    Op::SliceGet {
                        dst,
                        src: *reg,
                        idx,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: elem_ty,
                    origin: Some(MoveOrigin::ContainerSlot {
                        base: *reg,
                        field_idx: idx as u32,
                        dyn_idx: None,
                    }),
                })
            }
        }
    }

    fn extract_slice_elem_dyn<'t>(
        &mut self,
        scrut: &Scrutinee<'t>,
        idx_reg: Reg,
        elem_ty: &'t CheckedTy,
        subpat: &CheckedPat,
    ) -> Result<Scrutinee<'t>, CompileError> {
        let span = subpat.span;
        let dst = self.alloc_reg()?;
        match scrut {
            Scrutinee::PeeledPlace {
                reg,
                is_mut,
                owned,
                ..
            } if pat_wants_ref_scrutinee(subpat) => {
                self.emit(
                    Op::RefIndex {
                        dst,
                        base: *reg,
                        idx: idx_reg,
                        kind: IndexKind::Slice,
                        is_mut: *is_mut,
                    },
                    span,
                );
                let origin = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    Some(MoveOrigin::ContainerSlot {
                        base: cval,
                        field_idx: 0,
                        dyn_idx: Some(idx_reg),
                    })
                } else {
                    None
                };
                Ok(Scrutinee::PeeledPlace {
                    reg: dst,
                    is_mut: *is_mut,
                    inner_ty: elem_ty,
                    owned: *owned,
                    origin,
                })
            }
            Scrutinee::PeeledPlace { reg, owned, .. } => {
                let (src_reg, origin) = if *owned {
                    let cval = self.alloc_reg()?;
                    self.emit(
                        Op::DerefRead {
                            dst: cval,
                            ptr_reg: *reg,
                        },
                        span,
                    );
                    (
                        cval,
                        Some(MoveOrigin::ContainerSlot {
                            base: cval,
                            field_idx: 0,
                            dyn_idx: Some(idx_reg),
                        }),
                    )
                } else {
                    (*reg, None)
                };
                self.emit(
                    Op::ReadIndex {
                        dst,
                        base: src_reg,
                        idx: idx_reg,
                        kind: IndexKind::Slice,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: elem_ty,
                    origin,
                })
            }
            Scrutinee::Direct { reg, .. } => {
                self.emit(
                    Op::ReadIndex {
                        dst,
                        base: *reg,
                        idx: idx_reg,
                        kind: IndexKind::Slice,
                    },
                    span,
                );
                Ok(Scrutinee::Direct {
                    reg: dst,
                    ty: elem_ty,
                    origin: Some(MoveOrigin::ContainerSlot {
                        base: *reg,
                        field_idx: 0,
                        dyn_idx: Some(idx_reg),
                    }),
                })
            }
        }
    }
}

// ── Pure helpers ─────────────────────────────────────────────────────────

fn lower_struct_desc(s: &CheckedStruct) -> BcStructDesc {
    let display_fn = s.display_fn.map(|f| f.0 as FnIdx);
    let debug_fn = s.debug_fn.map(|f| f.0 as FnIdx);
    let error_source_fn = s.error_source_fn.map(|f| f.0 as FnIdx);
    let iter_next_fn = s.iter_next_fn.map(|f| f.0 as FnIdx);
    let iter_next_back_fn = s.iter_next_back_fn.map(|f| f.0 as FnIdx);
    let iter_len_fn = s.iter_len_fn.map(|f| f.0 as FnIdx);
    match &s.kind {
        CheckedStructKind::Named(fields) => BcStructDesc {
            name: s.name.clone(),
            is_tuple: false,
            is_unit: false,
            field_names: fields.iter().map(|f| f.name.clone()).collect(),
            field_tys: fields.iter().map(|f| f.ty.clone()).collect(),
            derives: s.derives.clone(),
            is_copy: s.is_copy,
            display_fn,
            debug_fn,
            error_source_fn,
            iter_next_fn,
            iter_next_back_fn,
            iter_len_fn,
        },
        CheckedStructKind::Tuple(elems) => BcStructDesc {
            name: s.name.clone(),
            is_tuple: true,
            is_unit: false,
            field_names: (0..elems.len()).map(|i| i.to_string()).collect(),
            field_tys: elems.clone(),
            derives: s.derives.clone(),
            is_copy: s.is_copy,
            display_fn,
            debug_fn,
            error_source_fn,
            iter_next_fn,
            iter_next_back_fn,
            iter_len_fn,
        },
        CheckedStructKind::Unit => BcStructDesc {
            name: s.name.clone(),
            is_tuple: false,
            is_unit: true,
            field_names: Vec::new(),
            field_tys: Vec::new(),
            derives: s.derives.clone(),
            is_copy: s.is_copy,
            display_fn,
            debug_fn,
            error_source_fn,
            iter_next_fn,
            iter_next_back_fn,
            iter_len_fn,
        },
    }
}

fn lower_enum_desc(e: &CheckedEnum) -> BcEnumDesc {
    let variants = e
        .variants
        .iter()
        .map(|v| match &v.kind {
            CheckedStructKind::Named(fields) => BcVariantDesc {
                name: v.name.clone(),
                is_tuple: false,
                is_unit: false,
                field_names: fields.iter().map(|f| f.name.clone()).collect(),
                field_tys: fields.iter().map(|f| f.ty.clone()).collect(),
                discriminant: v.discriminant,
            },
            CheckedStructKind::Tuple(elems) => BcVariantDesc {
                name: v.name.clone(),
                is_tuple: true,
                is_unit: false,
                field_names: (0..elems.len()).map(|i| i.to_string()).collect(),
                field_tys: elems.clone(),
                discriminant: v.discriminant,
            },
            CheckedStructKind::Unit => BcVariantDesc {
                name: v.name.clone(),
                is_tuple: false,
                is_unit: true,
                field_names: Vec::new(),
                field_tys: Vec::new(),
                discriminant: v.discriminant,
            },
        })
        .collect();
    BcEnumDesc {
        name: e.name.clone(),
        variants,
        derives: e.derives.clone(),
        is_copy: e.is_copy,
        display_fn: e.display_fn.map(|f| f.0 as FnIdx),
        debug_fn: e.debug_fn.map(|f| f.0 as FnIdx),
        error_source_fn: e.error_source_fn.map(|f| f.0 as FnIdx),
        iter_next_fn: e.iter_next_fn.map(|f| f.0 as FnIdx),
        iter_next_back_fn: e.iter_next_back_fn.map(|f| f.0 as FnIdx),
        iter_len_fn: e.iter_len_fn.map(|f| f.0 as FnIdx),
    }
}

fn lower_trait_desc(t: &tine_check::hir::CheckedTrait) -> BcTraitDesc {
    let methods = t
        .methods
        .iter()
        .map(|m| BcTraitMethodSig {
            name: m.name.clone(),
            receiver: m.receiver,
            params: m.params.clone(),
            ret_ty: m.ret_ty.clone(),
        })
        .collect();
    BcTraitDesc {
        name: t.name.clone(),
        methods,
        is_object_safe: t.is_object_safe,
    }
}

fn lower_vtable(v: &tine_check::hir::CheckedVtable) -> BcVtable {
    BcVtable {
        trait_id: v.trait_id.0 as u32,
        concrete_ty: v.concrete_ty.clone(),
        methods: v.methods.iter().map(|f| f.0 as FnIdx).collect(),
    }
}

fn ty_needs_drop_with_tables(
    ty: &CheckedTy,
    structs: &[bool],
    enums: &[bool],
    closures: &[bool],
) -> bool {
    match ty {
        CheckedTy::Rc(_)
        | CheckedTy::Weak(_)
        | CheckedTy::RefGuard { .. }
        | CheckedTy::Future(_)
        | CheckedTy::DynTrait(_)
        | CheckedTy::DynError
        | CheckedTy::Iterator { .. } => true,
        CheckedTy::Box(inner)
        | CheckedTy::RefCell(inner)
        | CheckedTy::Cell(inner)
        | CheckedTy::Vec(inner)
        | CheckedTy::Option(inner)
        | CheckedTy::Array { elem: inner, .. }
        | CheckedTy::BTreeSet(inner)
        | CheckedTy::HashSet(inner) => ty_needs_drop_with_tables(inner, structs, enums, closures),
        CheckedTy::Result { ok, err } => {
            ty_needs_drop_with_tables(ok, structs, enums, closures)
                || ty_needs_drop_with_tables(err, structs, enums, closures)
        }
        CheckedTy::Tuple(elems) => elems
            .iter()
            .any(|e| ty_needs_drop_with_tables(e, structs, enums, closures)),
        CheckedTy::BTreeMap { key, val } | CheckedTy::HashMap { key, val } => {
            ty_needs_drop_with_tables(key, structs, enums, closures)
                || ty_needs_drop_with_tables(val, structs, enums, closures)
        }
        CheckedTy::Struct(sid) => structs.get(sid.0).copied().unwrap_or(false),
        CheckedTy::Enum(eid) => enums.get(eid.0).copied().unwrap_or(false),
        CheckedTy::Closure { id, .. } => closures.get(id.0).copied().unwrap_or(false),
        _ => false,
    }
}

fn is_checked_ty_copy(ty: &CheckedTy, structs: &[CheckedStruct], enums: &[CheckedEnum]) -> bool {
    match ty {
        CheckedTy::Bool
        | CheckedTy::Char
        | CheckedTy::I8
        | CheckedTy::I16
        | CheckedTy::I32
        | CheckedTy::I64
        | CheckedTy::I128
        | CheckedTy::Isize
        | CheckedTy::U8
        | CheckedTy::U16
        | CheckedTy::U32
        | CheckedTy::U64
        | CheckedTy::U128
        | CheckedTy::Usize
        | CheckedTy::F32
        | CheckedTy::F64
        | CheckedTy::Unit
        | CheckedTy::Never
        | CheckedTy::Ordering
        | CheckedTy::DiffTag
        | CheckedTy::FnPtr { .. } => true,
        CheckedTy::Ref { is_mut, .. } => !is_mut,
        CheckedTy::Array { elem, .. } => is_checked_ty_copy(elem, structs, enums),
        CheckedTy::Tuple(elems) => elems.iter().all(|e| is_checked_ty_copy(e, structs, enums)),
        CheckedTy::Option(inner) => is_checked_ty_copy(inner, structs, enums),
        CheckedTy::Result { ok, err } => {
            is_checked_ty_copy(ok, structs, enums) && is_checked_ty_copy(err, structs, enums)
        }
        CheckedTy::Range(inner) | CheckedTy::RangeInclusive(inner) => {
            is_checked_ty_copy(inner, structs, enums)
        }
        CheckedTy::Struct(sid) => structs.get(sid.0).is_some_and(|s| s.is_copy),
        CheckedTy::Enum(eid) => enums.get(eid.0).is_some_and(|e| e.is_copy),
        CheckedTy::OpaqueParam { is_copy, .. } => *is_copy,
        _ => false,
    }
}

fn peel_refs_ty(ty: &CheckedTy) -> &CheckedTy {
    let mut cur = ty;
    while let CheckedTy::Ref { inner, .. } = cur {
        cur = inner;
    }
    cur
}

fn infer_into_iter_kind(ty: &CheckedTy) -> Option<(IterKind, CheckedTy)> {
    match ty {
        CheckedTy::Iterator { .. } => None,
        CheckedTy::Range(elem) => Some((IterKind::Range, (**elem).clone())),
        CheckedTy::RangeInclusive(elem) => Some((IterKind::RangeInclusive, (**elem).clone())),
        CheckedTy::Vec(elem) => Some((IterKind::VecIntoIter, (**elem).clone())),
        CheckedTy::Array { elem, .. } => Some((IterKind::ArrayIntoIter, (**elem).clone())),
        CheckedTy::Box(inner) => match inner.as_ref() {
            CheckedTy::Array { elem, .. } => Some((IterKind::ArrayIntoIter, (**elem).clone())),
            _ => None,
        },
        CheckedTy::BTreeMap { key, val } | CheckedTy::HashMap { key, val } => Some((
            IterKind::MapIntoIter,
            CheckedTy::Tuple(vec![(**key).clone(), (**val).clone()]),
        )),
        CheckedTy::BTreeSet(elem) | CheckedTy::HashSet(elem) => {
            Some((IterKind::SetIntoIter, (**elem).clone()))
        }
        CheckedTy::Option(elem) => Some((IterKind::OptionIntoIter, (**elem).clone())),
        CheckedTy::Ref { is_mut, inner } => match inner.as_ref() {
            CheckedTy::Vec(elem)
            | CheckedTy::Slice(elem)
            | CheckedTy::Array { elem, .. } => {
                let kind = if *is_mut {
                    IterKind::SliceIterMut
                } else {
                    IterKind::SliceIter
                };
                Some((
                    kind,
                    CheckedTy::Ref {
                        is_mut: *is_mut,
                        inner: elem.clone(),
                    },
                ))
            }
            CheckedTy::Box(boxed) => match boxed.as_ref() {
                CheckedTy::Array { elem, .. } => {
                    let kind = if *is_mut {
                        IterKind::SliceIterMut
                    } else {
                        IterKind::SliceIter
                    };
                    Some((
                        kind,
                        CheckedTy::Ref {
                            is_mut: *is_mut,
                            inner: elem.clone(),
                        },
                    ))
                }
                _ => None,
            },
            CheckedTy::BTreeMap { key, val } | CheckedTy::HashMap { key, val } => {
                let kind = if *is_mut {
                    IterKind::MapIterMut
                } else {
                    IterKind::MapIter
                };
                Some((
                    kind,
                    CheckedTy::Tuple(vec![
                        CheckedTy::Ref {
                            is_mut: false,
                            inner: key.clone(),
                        },
                        CheckedTy::Ref {
                            is_mut: *is_mut,
                            inner: val.clone(),
                        },
                    ]),
                ))
            }
            CheckedTy::BTreeSet(elem) | CheckedTy::HashSet(elem) if !is_mut => Some((
                IterKind::SetIter,
                CheckedTy::Ref {
                    is_mut: false,
                    inner: elem.clone(),
                },
            )),
            CheckedTy::Option(elem) => Some((
                IterKind::OptionIter,
                CheckedTy::Ref {
                    is_mut: *is_mut,
                    inner: elem.clone(),
                },
            )),
            CheckedTy::Iterator { .. } => None,
            _ => None,
        },
        _ => None,
    }
}

fn pat_needs_outer_ref(pat: &CheckedPat) -> Option<bool> {
    match &pat.kind {
        CheckedPatKind::Binding {
            by_ref: Some(m),
            subpat,
            ..
        } => {
            let sub = subpat.as_deref().and_then(pat_needs_outer_ref);
            merge_mut_req(Some(*m), sub)
        }
        CheckedPatKind::Binding {
            by_ref: None,
            subpat: Some(sp),
            ..
        } => pat_needs_outer_ref(sp),
        CheckedPatKind::Ref { .. } => None,
        CheckedPatKind::Tuple(ps) | CheckedPatKind::Slice(ps) | CheckedPatKind::Or(ps) => ps
            .iter()
            .fold(None, |acc, p| merge_mut_req(acc, pat_needs_outer_ref(p))),
        CheckedPatKind::Struct { fields, .. } | CheckedPatKind::EnumVariant { fields, .. } => {
            fields.iter().fold(None, |acc, (_, p)| {
                merge_mut_req(acc, pat_needs_outer_ref(p))
            })
        }
        CheckedPatKind::BuiltinVariant { fields, .. } => fields
            .iter()
            .fold(None, |acc, (_, p)| merge_mut_req(acc, pat_needs_outer_ref(p))),
        CheckedPatKind::CapStruct { fields, .. } => fields
            .iter()
            .fold(None, |acc, (_, p)| merge_mut_req(acc, pat_needs_outer_ref(p))),
        _ => None,
    }
}

fn merge_mut_req(a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (a, b) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        (None, None) => None,
    }
}

fn pat_wants_ref_scrutinee(pat: &CheckedPat) -> bool {
    match &pat.kind {
        CheckedPatKind::Binding { by_ref: Some(_), .. } => true,
        CheckedPatKind::Binding {
            by_ref: None,
            subpat: Some(sp),
            ..
        } => pat_wants_ref_scrutinee(sp),
        CheckedPatKind::Tuple(ps) | CheckedPatKind::Slice(ps) | CheckedPatKind::Or(ps) => {
            ps.iter().any(pat_wants_ref_scrutinee)
        }
        CheckedPatKind::Struct { fields, .. } | CheckedPatKind::EnumVariant { fields, .. } => {
            fields.iter().any(|(_, p)| pat_wants_ref_scrutinee(p))
        }
        CheckedPatKind::BuiltinVariant { fields, .. } => {
            fields.iter().any(|(_, p)| pat_wants_ref_scrutinee(p))
        }
        CheckedPatKind::CapStruct { fields, .. } => {
            fields.iter().any(|(_, p)| pat_wants_ref_scrutinee(p))
        }
        _ => false,
    }
}

fn expr_is_behind_ref(expr: &CheckedExpr) -> bool {
    if matches!(
        &expr.ty,
        CheckedTy::Ref { .. } | CheckedTy::Rc(_) | CheckedTy::RefGuard { .. }
    ) {
        return true;
    }
    match &expr.kind {
        CheckedExprKind::Field { base, .. }
        | CheckedExprKind::Index { base, .. }
        | CheckedExprKind::AutoDeref(base)
        | CheckedExprKind::Unary {
            op: UnaryOp::Deref,
            expr: base,
        }
        | CheckedExprKind::Unsize { expr: base, .. } => expr_is_behind_ref(base),
        _ => false,
    }
}

fn make_scrutinee<'t>(
    reg: &Reg,
    expr_ty: &'t CheckedTy,
    peeled_ref_mut: Option<bool>,
    origin: Option<MoveOrigin>,
) -> Scrutinee<'t> {
    match peeled_ref_mut {
        Some(is_mut) => Scrutinee::PeeledPlace {
            reg: *reg,
            is_mut,
            inner_ty: expr_ty,
            owned: origin.is_some(),
            origin,
        },
        None => Scrutinee::Direct {
            reg: *reg,
            ty: expr_ty,
            origin,
        },
    }
}

fn scrutinee_origin(scrut: &Scrutinee<'_>) -> Option<MoveOrigin> {
    match scrut {
        Scrutinee::Direct { origin, .. } => *origin,
        Scrutinee::PeeledPlace { .. } => None,
    }
}

fn scrutinee_raw_reg(scrut: &Scrutinee<'_>) -> Reg {
    match scrut {
        Scrutinee::Direct { reg, .. } | Scrutinee::PeeledPlace { reg, .. } => *reg,
    }
}

fn scrutinee_inner_ty<'t>(scrut: &Scrutinee<'t>) -> &'t CheckedTy {
    match scrut {
        Scrutinee::Direct { ty, .. } => ty,
        Scrutinee::PeeledPlace { inner_ty, .. } => inner_ty,
    }
}

fn builtin_variant_field_tys(ty: &CheckedTy) -> Vec<CheckedTy> {
    match peel_refs_ty(ty) {
        CheckedTy::Option(t) => vec![(**t).clone()],
        CheckedTy::Result { ok, err } => vec![(**ok).clone(), (**err).clone()],
        _ => Vec::new(),
    }
}

fn is_rest_pat(pat: &CheckedPat) -> bool {
    matches!(pat.kind, CheckedPatKind::Rest)
        || matches!(
            &pat.kind,
            CheckedPatKind::Binding {
                subpat: Some(sp),
                ..
            } if matches!(sp.kind, CheckedPatKind::Rest)
        )
}

fn collect_pat_bindings_canonical(pat: &CheckedPat, out: &mut BTreeMap<String, VarId>) {
    match &pat.kind {
        CheckedPatKind::Binding {
            var_id,
            name,
            subpat,
            ..
        } => {
            out.entry(name.clone()).or_insert(*var_id);
            if let Some(sp) = subpat {
                collect_pat_bindings_canonical(sp, out);
            }
        }
        CheckedPatKind::Tuple(ps) | CheckedPatKind::Slice(ps) => {
            for p in ps {
                collect_pat_bindings_canonical(p, out);
            }
        }
        CheckedPatKind::Struct { fields, .. } | CheckedPatKind::EnumVariant { fields, .. } => {
            for (_, p) in fields {
                collect_pat_bindings_canonical(p, out);
            }
        }
        CheckedPatKind::BuiltinVariant { fields, .. } => {
            for (_, p) in fields {
                collect_pat_bindings_canonical(p, out);
            }
        }
        CheckedPatKind::CapStruct { fields, .. } => {
            for (_, p) in fields {
                collect_pat_bindings_canonical(p, out);
            }
        }
        CheckedPatKind::Ref { pat: inner, .. } => collect_pat_bindings_canonical(inner, out),
        CheckedPatKind::Or(alts) => {
            if let Some(first) = alts.first() {
                collect_pat_bindings_canonical(first, out);
            }
        }
        _ => {}
    }
}

fn expr_contains_let(expr: &CheckedExpr) -> bool {
    match &expr.kind {
        CheckedExprKind::Let { .. } => true,
        CheckedExprKind::Binary {
            op: BinOp::And,
            lhs,
            rhs,
        } => expr_contains_let(lhs) || expr_contains_let(rhs),
        _ => false,
    }
}

fn flatten_and_clauses<'a>(expr: &'a CheckedExpr, out: &mut Vec<&'a CheckedExpr>) {
    if let CheckedExprKind::Binary {
        op: BinOp::And,
        lhs,
        rhs,
    } = &expr.kind
    {
        flatten_and_clauses(lhs, out);
        flatten_and_clauses(rhs, out);
    } else {
        out.push(expr);
    }
}
