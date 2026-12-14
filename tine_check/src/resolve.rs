use std::collections::{BTreeMap, BTreeSet};
use tine_proto::CapProfile;
use tine_syntax::ast::*;
use tine_syntax::{SourceMap, Span};

use crate::diag::Diagnostic;
use crate::generated_caps::ReceiverKind;
use crate::hir::{CapTyKind, DeriveKind};
use crate::lint::lint_program_with_lib_exports_and_profile;
use crate::modules::ModuleProvider;
use crate::types::{
    BuiltinTrait, InferTy, RawEnumId, RawFnId, RawStructId, RawTraitId, builtins,
    substitute_infer_ty,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct ModuleId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawTypeAliasId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawConstId(pub usize);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolvedTypeTarget {
    Struct(RawStructId),
    Enum(RawEnumId),
    TypeAlias(RawTypeAliasId),
    Builtin(BuiltinTypeTarget),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinTypeTarget {
    Bool,
    Char,
    I8,
    I16,
    I32,
    I64,
    I128,
    Isize,
    U8,
    U16,
    U32,
    U64,
    U128,
    Usize,
    F32,
    F64,
    Str,
    String,
    Vec,
    Option,
    Result,
    TineResultAlias,
    Box,
    BTreeMap,
    BTreeSet,
    HashMap,
    HashSet,
    Ordering,
    TineError,
    JsonValue,
    Regex,
    RegexMatch,
    Captures,
    DiffLine,
    DiffTag,
    FmtFormatter,
    FmtError,
    FmtAlignment,
    FmtResult,
    FmtDebugStruct,
    FmtDebugTuple,
    FmtDebugList,
    FmtDebugSet,
    FmtDebugMap,
    Rc,
    Weak,
    RefCell,
    Cell,
    Ref,
    RefMut,
    BorrowError,
    BorrowMutError,
    Cap(CapTyKind),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolvedValueTarget {
    Fn(RawFnId),
    Const(RawConstId),
    BuiltinFn(String),
    StructCtor(RawStructId),
    EnumVariant {
        enum_id: RawEnumId,
        variant_idx: usize,
    },
    BuiltinVariant {
        kind: BuiltinVariantRef,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BuiltinVariantRef {
    Some,
    None,
    Ok,
    Err,
    OrderingLess,
    OrderingEqual,
    OrderingGreater,
    DiffTagEqual,
    DiffTagDelete,
    DiffTagInsert,
    JsonNull,
    JsonBool,
    JsonInt,
    JsonFloat,
    JsonString,
    JsonArray,
    JsonObject,
    GrantDir,
    GrantFile,
    GrantVc,
    TineError(String),
    FmtAlignmentLeft,
    FmtAlignmentRight,
    FmtAlignmentCenter,
    FmtError,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolvedTraitTarget {
    User(RawTraitId),
    Builtin(BuiltinTrait),
    FnTrait(crate::hir::ClosureKind),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResolvedModTarget {
    UserMod(ModuleId),
    StdMod(String),
    EnumType(RawEnumId),
    BuiltinEnum(BuiltinTypeTarget),
}

#[derive(Debug, Clone)]
pub struct ModuleScope {
    pub id: ModuleId,
    pub crate_root: ModuleId,
    pub parent: Option<ModuleId>,
    pub name: String,
    pub is_lib: bool,
    pub has_prelude: bool,
    pub submods: BTreeMap<String, (ModuleId, bool)>,
    pub structs: BTreeMap<String, (RawStructId, bool)>,
    pub enums: BTreeMap<String, (RawEnumId, bool)>,
    pub traits: BTreeMap<String, (RawTraitId, bool)>,
    pub type_aliases: BTreeMap<String, (RawTypeAliasId, bool)>,
    pub fns: BTreeMap<String, (RawFnId, bool)>,
    pub consts: BTreeMap<String, (RawConstId, bool)>,
    pub imported_types: BTreeMap<String, (ResolvedTypeTarget, bool)>,
    pub imported_values: BTreeMap<String, (ResolvedValueTarget, bool)>,
    pub imported_traits: BTreeMap<String, (ResolvedTraitTarget, bool)>,
    pub imported_mods: BTreeMap<String, (ResolvedModTarget, bool)>,
}

#[derive(Debug, Clone)]
pub struct RawGenericParam {
    pub name: String,
    pub index: usize,
    pub bounds: Vec<ResolvedTraitBound>,
}

#[derive(Debug, Clone)]
pub struct ResolvedTraitBound {
    pub trait_target: ResolvedTraitTarget,
    pub type_args: Vec<InferTy>,
    pub assoc_item: Option<InferTy>,
}

#[derive(Debug, Clone)]
pub struct RawStructDef {
    pub id: RawStructId,
    pub module_id: ModuleId,
    pub name: String,
    pub qual_name: String,
    pub is_pub: bool,
    pub generic_params: Vec<RawGenericParam>,
    pub kind: RawStructKind,
    pub derives: Vec<DeriveKind>,
    pub is_copy: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub enum RawStructKind {
    Named(Vec<RawFieldDef>),
    Tuple(Vec<InferTy>),
    Unit,
}

#[derive(Debug, Clone)]
pub struct RawFieldDef {
    pub name: String,
    pub ty: InferTy,
    pub is_pub: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawEnumDef {
    pub id: RawEnumId,
    pub module_id: ModuleId,
    pub name: String,
    pub qual_name: String,
    pub is_pub: bool,
    pub generic_params: Vec<RawGenericParam>,
    pub variants: Vec<RawVariantDef>,
    pub derives: Vec<DeriveKind>,
    pub is_copy: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawVariantDef {
    pub name: String,
    pub kind: RawStructKind,
    pub discriminant: Option<i64>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawTraitDef {
    pub id: RawTraitId,
    pub module_id: ModuleId,
    pub name: String,
    pub qual_name: String,
    pub is_pub: bool,
    pub generic_params: Vec<RawGenericParam>,
    pub supertraits: Vec<ResolvedTraitBound>,
    pub methods: Vec<RawTraitMethod>,
    pub is_object_safe: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawTraitMethod {
    pub name: String,
    pub receiver: ReceiverKind,
    pub generic_params: Vec<RawGenericParam>,
    pub params: Vec<(String, InferTy)>,
    pub ret_ty: InferTy,
    pub default_fn: Option<RawFnId>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawTypeAlias {
    pub id: RawTypeAliasId,
    pub module_id: ModuleId,
    pub name: String,
    pub is_pub: bool,
    pub generic_params: Vec<RawGenericParam>,
    pub raw_ty: Option<Ty>,
    pub resolved_ty: Option<InferTy>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawFnParam {
    pub pat: Pat,
    pub name: String,
    pub ty: InferTy,
    pub is_mut: bool,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawFnDef {
    pub id: RawFnId,
    pub module_id: ModuleId,
    pub name: String,
    pub qual_name: String,
    pub is_pub: bool,
    pub is_async: bool,
    pub generic_params: Vec<RawGenericParam>,
    pub receiver: ReceiverKind,
    pub params: Vec<RawFnParam>,
    pub ret_ty: InferTy,
    pub impl_iter_ret: Option<(usize, InferTy)>,
    pub body: Option<Block>,
    pub owner_self_ty: Option<InferTy>,
    pub impl_trait: Option<ResolvedTraitTarget>,
    pub assoc_types: BTreeMap<String, InferTy>,
    pub span: Span,
}

#[derive(Debug, Clone)]
pub struct RawConstDef {
    pub id: RawConstId,
    pub module_id: ModuleId,
    pub name: String,
    pub qual_name: String,
    pub is_pub: bool,
    pub ty: InferTy,
    pub value_expr: Option<Expr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum MethodOwnerKey {
    Struct(RawStructId),
    Enum(RawEnumId),
}

#[derive(Debug, Clone)]
pub struct RawTraitImpl {
    pub module_id: ModuleId,
    pub trait_target: ResolvedTraitTarget,
    pub trait_args: Vec<InferTy>,
    pub self_ty: InferTy,
    pub generic_params: Vec<RawGenericParam>,
    pub assoc_types: BTreeMap<String, InferTy>,
    pub methods: BTreeMap<String, RawFnId>,
    pub span: Span,
}

pub struct ResolvedProgram {
    pub modules: Vec<ModuleScope>,
    pub lib_roots: BTreeMap<String, ModuleId>,
    pub structs: Vec<RawStructDef>,
    pub enums: Vec<RawEnumDef>,
    pub traits: Vec<RawTraitDef>,
    pub type_aliases: Vec<RawTypeAlias>,
    pub fns: Vec<RawFnDef>,
    pub consts: Vec<RawConstDef>,
    pub inherent_methods: BTreeMap<MethodOwnerKey, BTreeMap<String, Vec<RawFnId>>>,
    pub trait_impls: Vec<RawTraitImpl>,
    pub next_impl_iter_id: usize,
}

struct LoadedLib {
    name: String,
    program: Program,
    source_map: SourceMap,
    import_span: Span,
}

pub fn load_and_resolve(
    main_program: &Program,
    provider: &dyn ModuleProvider,
    diags: &mut Vec<Diagnostic>,
) -> ResolvedProgram {
    load_and_resolve_with_profile(main_program, provider, CapProfile::default(), diags)
}

pub fn load_and_resolve_with_profile(
    main_program: &Program,
    provider: &dyn ModuleProvider,
    profile: CapProfile,
    diags: &mut Vec<Diagnostic>,
) -> ResolvedProgram {
    // 1. Recursively discover and load `lib::<mod>` modules.
    let mut lib_requests: Vec<(String, Span)> = Vec::new();
    collect_lib_refs_in_items(&main_program.items, &mut lib_requests);

    let mut loaded_libs: BTreeMap<String, LoadedLib> = BTreeMap::new();
    let mut failed_libs: BTreeSet<String> = BTreeSet::new();
    let mut cursor = 0usize;

    while cursor < lib_requests.len() {
        let (mod_name, import_span) = lib_requests[cursor].clone();
        cursor += 1;
        if loaded_libs.contains_key(&mod_name) || failed_libs.contains(&mod_name) {
            continue;
        }
        match provider.load_module(&mod_name) {
            Ok(Some(src)) => {
                let parsed = tine_syntax::parse(&src);
                if parsed.has_errors() {
                    for err in &parsed.errors {
                        let lc = parsed.source_map.line_col(err.span.start);
                        diags.push(
                            Diagnostic::new(
                                "T0000",
                                format!("[lib::{mod_name}:{lc}] syntax error: {}", err.message),
                                import_span,
                            )
                            .with_help("fix the syntax error in the shared library module"),
                        );
                    }
                }
                collect_lib_refs_in_items(&parsed.program.items, &mut lib_requests);
                loaded_libs.insert(
                    mod_name.clone(),
                    LoadedLib {
                        name: mod_name,
                        program: parsed.program,
                        source_map: parsed.source_map,
                        import_span,
                    },
                );
            }
            Ok(None) => {
                failed_libs.insert(mod_name.clone());
                diags.push(
                    Diagnostic::new(
                        "T0103",
                        format!("shared library module `lib::{mod_name}` not found"),
                        import_span,
                    )
                    .with_help("ensure the ModuleProvider provides this module or check the module name"),
                );
            }
            Err(err) => {
                failed_libs.insert(mod_name.clone());
                diags.push(
                    Diagnostic::new(
                        "T0102",
                        format!("failed to load library module `lib::{mod_name}`: {err}"),
                        import_span,
                    ),
                );
            }
        }
    }

    // Collect public item names from loaded libraries for T1 lint `lib::<mod>::*` support.
    let mut lib_exports: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (lib_name, lib) in &loaded_libs {
        let mut names = Vec::new();
        for item in &lib.program.items {
            match item {
                Item::Struct(s) if s.visibility.is_pub() => names.push(s.name.clone()),
                Item::Enum(e) if e.visibility.is_pub() => names.push(e.name.clone()),
                Item::Trait(t) if t.visibility.is_pub() => names.push(t.name.clone()),
                Item::TypeAlias(t) if t.visibility.is_pub() => names.push(t.name.clone()),
                Item::Mod(m) if m.visibility.is_pub() => names.push(m.name.clone()),
                _ => {}
            }
        }
        lib_exports.insert(lib_name.clone(), names);
    }

    // Run T1 lint on every loaded `lib::<mod>` and the main program.
    for lib in loaded_libs.values() {
        let mut lib_diags = Vec::new();
        lint_program_with_lib_exports_and_profile(&lib.program, &lib_exports, profile, &mut lib_diags);
        for d in lib_diags {
            let lc = lib.source_map.line_col(d.span.start);
            let mut mapped = Diagnostic::new(
                d.code,
                format!("[lib::{}:{lc}] {}", lib.name, d.message),
                lib.import_span,
            );
            if let Some(h) = d.help {
                mapped = mapped.with_help(h);
            }
            diags.push(mapped);
        }
    }
    lint_program_with_lib_exports_and_profile(main_program, &lib_exports, profile, diags);

    // 2. Build module hierarchy and allocate raw item IDs.
    let mut res = ResolvedProgram {
        modules: Vec::new(),
        lib_roots: BTreeMap::new(),
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        type_aliases: Vec::new(),
        fns: Vec::new(),
        consts: Vec::new(),
        inherent_methods: BTreeMap::new(),
        trait_impls: Vec::new(),
        next_impl_iter_id: 0,
    };

    let main_root = res.alloc_module(ModuleId(0), None, "crate".to_string(), false);
    res.collect_module_items(main_root, &main_program.items, "crate", diags);

    let mut lib_asts: Vec<(ModuleId, String, &Program)> = Vec::new();
    for (lib_name, lib) in &loaded_libs {
        let next_id = ModuleId(res.modules.len());
        let lib_mod_id = res.alloc_module(next_id, None, lib_name.clone(), true);
        res.lib_roots.insert(lib_name.clone(), lib_mod_id);
        let prefix = format!("lib::{lib_name}");
        res.collect_module_items(lib_mod_id, &lib.program.items, &prefix, diags);
        lib_asts.push((lib_mod_id, prefix, &lib.program));
    }

    // 3. Resolve `use` declarations across modules (fixed-point for re-exports).
    let mut use_decls: Vec<(ModuleId, &UseDecl)> = Vec::new();
    collect_use_decls(main_root, &main_program.items, &res, &mut use_decls);
    for (lib_mod_id, _, prog) in &lib_asts {
        collect_use_decls(*lib_mod_id, &prog.items, &res, &mut use_decls);
    }

    let mut use_resolved = vec![false; use_decls.len()];
    for _pass in 0..4 {
        let mut changed = false;
        for (idx, (mod_id, u)) in use_decls.iter().enumerate() {
            if use_resolved[idx] {
                continue;
            }
            if res.resolve_use_decl(*mod_id, u, false, diags) {
                use_resolved[idx] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for (idx, (mod_id, u)) in use_decls.iter().enumerate() {
        if !use_resolved[idx] {
            let _ = res.resolve_use_decl(*mod_id, u, true, diags);
        }
    }

    // 4. Resolve item signatures (type aliases, structs, enums, traits, fns, consts, impls).
    let mut mod_items_list: Vec<(ModuleId, &[Item])> = Vec::new();
    collect_module_item_slices(main_root, &main_program.items, &res, &mut mod_items_list);
    for (lib_mod_id, _, prog) in &lib_asts {
        collect_module_item_slices(*lib_mod_id, &prog.items, &res, &mut mod_items_list);
    }

    // Resolve type aliases first
    let mut ta_asts: Vec<(ModuleId, RawTypeAliasId, &TypeAliasDef)> = Vec::new();
    for &(mod_id, items) in &mod_items_list {
        for it in items {
            if let Item::TypeAlias(ta) = it
                && let Some(&(tid, _)) = res.modules[mod_id.0].type_aliases.get(&ta.name)
            {
                ta_asts.push((mod_id, tid, ta));
            }
        }
    }
    for pass in 0..3 {
        let mut scratch_diags = Vec::new();
        let target_diags = if pass == 2 { &mut *diags } else { &mut scratch_diags };
        for &(mod_id, tid, ta) in &ta_asts {
            let gp = res.resolve_generic_params(mod_id, &ta.generic_params, &[], None, target_diags);
            res.type_aliases[tid.0].generic_params = gp.clone();
            if let Some(ty) = &ta.ty {
                let resolved = res.resolve_ty(mod_id, ty, &gp, None, target_diags);
                res.type_aliases[tid.0].resolved_ty = Some(resolved);
            }
        }
    }

    // Resolve Structs & Enums
    for &(mod_id, items) in &mod_items_list {
        for it in items {
            match it {
                Item::Struct(s) => {
                    if let Some(&(sid, _)) = res.modules[mod_id.0].structs.get(&s.name) {
                        res.resolve_struct_sig(mod_id, sid, s, diags);
                    }
                }
                Item::Enum(e) => {
                    if let Some(&(eid, _)) = res.modules[mod_id.0].enums.get(&e.name) {
                        res.resolve_enum_sig(mod_id, eid, e, diags);
                    }
                }
                _ => {}
            }
        }
    }

    // Resolve Traits
    for &(mod_id, items) in &mod_items_list {
        for it in items {
            if let Item::Trait(tr) = it
                && let Some(&(tid, _)) = res.modules[mod_id.0].traits.get(&tr.name)
            {
                res.resolve_trait_sig(mod_id, tid, tr, diags);
            }
        }
    }

    // Resolve Free Fns & Consts
    for &(mod_id, items) in &mod_items_list {
        for it in items {
            match it {
                Item::Fn(f) => {
                    if let Some(&(fid, _)) = res.modules[mod_id.0].fns.get(&f.name) {
                        res.resolve_fn_sig(mod_id, fid, f, None, &[], None, None, diags);
                    }
                }
                Item::Const(c) => {
                    if let Some(&(cid, _)) = res.modules[mod_id.0].consts.get(&c.name) {
                        let ty = res.resolve_ty(mod_id, &c.ty, &[], None, diags);
                        res.consts[cid.0].ty = ty;
                    }
                }
                Item::Static(s) => {
                    if let Some(&(cid, _)) = res.modules[mod_id.0].consts.get(&s.name) {
                        let ty = res.resolve_ty(mod_id, &s.ty, &[], None, diags);
                        res.consts[cid.0].ty = ty;
                    }
                }
                _ => {}
            }
        }
    }

    // Resolve Impl Blocks
    for &(mod_id, items) in &mod_items_list {
        for it in items {
            if let Item::Impl(imp) = it {
                res.resolve_impl_block(mod_id, imp, diags);
            }
        }
    }

    // Validate #[derive(...)] preconditions
    res.validate_derives(diags);

    res
}

impl ResolvedProgram {
    fn alloc_module(
        &mut self,
        crate_root: ModuleId,
        parent: Option<ModuleId>,
        name: String,
        is_lib: bool,
    ) -> ModuleId {
        let id = ModuleId(self.modules.len());
        self.modules.push(ModuleScope {
            id,
            crate_root,
            parent,
            name,
            is_lib,
            has_prelude: false,
            submods: BTreeMap::new(),
            structs: BTreeMap::new(),
            enums: BTreeMap::new(),
            traits: BTreeMap::new(),
            type_aliases: BTreeMap::new(),
            fns: BTreeMap::new(),
            consts: BTreeMap::new(),
            imported_types: BTreeMap::new(),
            imported_values: BTreeMap::new(),
            imported_traits: BTreeMap::new(),
            imported_mods: BTreeMap::new(),
        });
        id
    }

    fn collect_module_items(
        &mut self,
        mod_id: ModuleId,
        items: &[Item],
        prefix: &str,
        diags: &mut Vec<Diagnostic>,
    ) {
        let crate_root = self.modules[mod_id.0].crate_root;
        for item in items {
            match item {
                Item::Struct(s) => {
                    let id = RawStructId(self.structs.len());
                    let derives = parse_derives(&s.attrs);
                    let qual_name = if mod_id == crate_root && !self.modules[mod_id.0].is_lib {
                        s.name.clone()
                    } else {
                        format!("{prefix}::{}", s.name)
                    };
                    self.structs.push(RawStructDef {
                        id,
                        module_id: mod_id,
                        name: s.name.clone(),
                        qual_name,
                        is_pub: s.visibility.is_pub(),
                        generic_params: Vec::new(),
                        kind: match &s.kind {
                            StructKind::Named(_) => RawStructKind::Named(Vec::new()),
                            StructKind::Tuple(_) => RawStructKind::Tuple(Vec::new()),
                            StructKind::Unit => RawStructKind::Unit,
                        },
                        is_copy: derives.contains(&DeriveKind::Copy),
                        derives,
                        span: s.span,
                    });
                    if self.modules[mod_id.0]
                        .structs
                        .insert(s.name.clone(), (id, s.visibility.is_pub()))
                        .is_some()
                    {
                        diags.push(Diagnostic::new(
                            "T0100",
                            format!("duplicate definition of struct `{}`", s.name),
                            s.name_span,
                        ));
                    }
                }
                Item::Enum(e) => {
                    let id = RawEnumId(self.enums.len());
                    let derives = parse_derives(&e.attrs);
                    let qual_name = if mod_id == crate_root && !self.modules[mod_id.0].is_lib {
                        e.name.clone()
                    } else {
                        format!("{prefix}::{}", e.name)
                    };
                    self.enums.push(RawEnumDef {
                        id,
                        module_id: mod_id,
                        name: e.name.clone(),
                        qual_name,
                        is_pub: e.visibility.is_pub(),
                        generic_params: Vec::new(),
                        variants: Vec::new(),
                        is_copy: derives.contains(&DeriveKind::Copy),
                        derives,
                        span: e.span,
                    });
                    if self.modules[mod_id.0]
                        .enums
                        .insert(e.name.clone(), (id, e.visibility.is_pub()))
                        .is_some()
                    {
                        diags.push(Diagnostic::new(
                            "T0100",
                            format!("duplicate definition of enum `{}`", e.name),
                            e.name_span,
                        ));
                    }
                }
                Item::Trait(t) => {
                    let id = RawTraitId(self.traits.len());
                    let qual_name = if mod_id == crate_root && !self.modules[mod_id.0].is_lib {
                        t.name.clone()
                    } else {
                        format!("{prefix}::{}", t.name)
                    };
                    self.traits.push(RawTraitDef {
                        id,
                        module_id: mod_id,
                        name: t.name.clone(),
                        qual_name,
                        is_pub: t.visibility.is_pub(),
                        generic_params: Vec::new(),
                        supertraits: Vec::new(),
                        methods: Vec::new(),
                        is_object_safe: true,
                        span: t.span,
                    });
                    if self.modules[mod_id.0]
                        .traits
                        .insert(t.name.clone(), (id, t.visibility.is_pub()))
                        .is_some()
                    {
                        diags.push(Diagnostic::new(
                            "T0100",
                            format!("duplicate definition of trait `{}`", t.name),
                            t.name_span,
                        ));
                    }
                }
                Item::TypeAlias(ta) => {
                    let id = RawTypeAliasId(self.type_aliases.len());
                    self.type_aliases.push(RawTypeAlias {
                        id,
                        module_id: mod_id,
                        name: ta.name.clone(),
                        is_pub: ta.visibility.is_pub(),
                        generic_params: Vec::new(),
                        raw_ty: ta.ty.clone(),
                        resolved_ty: None,
                        span: ta.span,
                    });
                    self.modules[mod_id.0]
                        .type_aliases
                        .insert(ta.name.clone(), (id, ta.visibility.is_pub()));
                }
                Item::Fn(f) => {
                    let id = RawFnId(self.fns.len());
                    let qual_name = if mod_id == crate_root && !self.modules[mod_id.0].is_lib {
                        f.name.clone()
                    } else {
                        format!("{prefix}::{}", f.name)
                    };
                    self.fns.push(RawFnDef {
                        id,
                        module_id: mod_id,
                        name: f.name.clone(),
                        qual_name,
                        is_pub: f.visibility.is_pub(),
                        is_async: f.is_async,
                        generic_params: Vec::new(),
                        receiver: ReceiverKind::None,
                        params: Vec::new(),
                        ret_ty: InferTy::Unit,
                        impl_iter_ret: None,
                        body: f.body.clone(),
                        owner_self_ty: None,
                        impl_trait: None,
                        assoc_types: BTreeMap::new(),
                        span: f.span,
                    });
                    if self.modules[mod_id.0]
                        .fns
                        .insert(f.name.clone(), (id, f.visibility.is_pub()))
                        .is_some()
                    {
                        diags.push(Diagnostic::new(
                            "T0100",
                            format!("duplicate definition of function `{}`", f.name),
                            f.name_span,
                        ));
                    }
                }
                Item::Const(c) => {
                    let id = RawConstId(self.consts.len());
                    let qual_name = if mod_id == crate_root && !self.modules[mod_id.0].is_lib {
                        c.name.clone()
                    } else {
                        format!("{prefix}::{}", c.name)
                    };
                    self.consts.push(RawConstDef {
                        id,
                        module_id: mod_id,
                        name: c.name.clone(),
                        qual_name,
                        is_pub: c.visibility.is_pub(),
                        ty: InferTy::Unit,
                        value_expr: c.value.clone(),
                        span: c.span,
                    });
                    self.modules[mod_id.0]
                        .consts
                        .insert(c.name.clone(), (id, c.visibility.is_pub()));
                }
                Item::Static(s) => {
                    let id = RawConstId(self.consts.len());
                    let qual_name = if mod_id == crate_root && !self.modules[mod_id.0].is_lib {
                        s.name.clone()
                    } else {
                        format!("{prefix}::{}", s.name)
                    };
                    self.consts.push(RawConstDef {
                        id,
                        module_id: mod_id,
                        name: s.name.clone(),
                        qual_name,
                        is_pub: s.visibility.is_pub(),
                        ty: InferTy::Unit,
                        value_expr: s.value.clone(),
                        span: s.span,
                    });
                    self.modules[mod_id.0]
                        .consts
                        .insert(s.name.clone(), (id, s.visibility.is_pub()));
                }
                Item::Mod(m) => {
                    if let Some(sub_items) = &m.items {
                        let sub_id = self.alloc_module(
                            crate_root,
                            Some(mod_id),
                            m.name.clone(),
                            self.modules[mod_id.0].is_lib,
                        );
                        self.modules[mod_id.0]
                            .submods
                            .insert(m.name.clone(), (sub_id, m.visibility.is_pub()));
                        let sub_prefix = format!("{prefix}::{}", m.name);
                        self.collect_module_items(sub_id, sub_items, &sub_prefix, diags);
                    }
                }
                _ => {}
            }
        }
    }

    fn resolve_use_decl(
        &mut self,
        mod_id: ModuleId,
        u: &UseDecl,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        let mut all_ok = true;
        let is_reexport = u.visibility.is_pub();
        for flat in u.tree.flatten() {
            if flat.segments.is_empty() {
                continue;
            }
            let segs: Vec<&str> = flat.segments.iter().map(String::as_str).collect();
            if flat.is_glob {
                if segs == ["tine_std", "prelude"] {
                    self.modules[mod_id.0].has_prelude = true;
                    continue;
                }
                if !self.import_glob(mod_id, &segs, is_reexport, flat.span, emit_errors, diags) {
                    all_ok = false;
                }
                continue;
            }

            let bind_name = flat
                .alias
                .clone()
                .unwrap_or_else(|| flat.segments.last().cloned().unwrap_or_default());

            if !self.import_single(
                mod_id,
                &segs,
                &bind_name,
                is_reexport,
                flat.span,
                emit_errors,
                diags,
            ) {
                all_ok = false;
            }
        }
        all_ok
    }

    fn import_glob(
        &mut self,
        mod_id: ModuleId,
        segs: &[&str],
        is_reexport: bool,
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        if segs == ["tine_std", "diff"] {
            self.modules[mod_id.0]
                .imported_types
                .insert("DiffTag".to_string(), (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::DiffTag), is_reexport));
            self.modules[mod_id.0]
                .imported_types
                .insert("DiffLine".to_string(), (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::DiffLine), is_reexport));
            self.modules[mod_id.0]
                .imported_mods
                .insert("DiffTag".to_string(), (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::DiffTag), is_reexport));
            for f in [
                "diff_lines",
                "unified_diff",
                "apply_patch",
                "unified_diff_file",
                "unified_diff_bytes",
            ] {
                self.modules[mod_id.0].imported_values.insert(
                    f.to_string(),
                    (ResolvedValueTarget::BuiltinFn(format!("tine_std::diff::{f}")), is_reexport),
                );
            }
            return true;
        }
        if segs == ["tine_std", "json"] {
            self.modules[mod_id.0].imported_types.insert(
                "Value".to_string(),
                (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::JsonValue), is_reexport),
            );
            self.modules[mod_id.0].imported_mods.insert(
                "Value".to_string(),
                (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::JsonValue), is_reexport),
            );
            self.modules[mod_id.0].imported_traits.insert(
                "TineJson".to_string(),
                (ResolvedTraitTarget::Builtin(BuiltinTrait::TineJson), is_reexport),
            );
            for f in ["parse", "to_string", "to_string_pretty", "to_json", "from_json", "to_json_string", "from_json_str"] {
                self.modules[mod_id.0].imported_values.insert(
                    f.to_string(),
                    (ResolvedValueTarget::BuiltinFn(format!("tine_std::json::{f}")), is_reexport),
                );
            }
            return true;
        }
        if segs == ["tine_std", "regex"] {
            for (n, bt) in [("Regex", BuiltinTypeTarget::Regex), ("Match", BuiltinTypeTarget::RegexMatch), ("Captures", BuiltinTypeTarget::Captures)] {
                self.modules[mod_id.0].imported_types.insert(n.to_string(), (ResolvedTypeTarget::Builtin(bt), is_reexport));
            }
            self.modules[mod_id.0].imported_mods.insert(
                "Regex".to_string(),
                (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Regex), is_reexport),
            );
            return true;
        }
        if segs == ["tine_std", "collections"] {
            for (n, bt) in [
                ("BTreeMap", BuiltinTypeTarget::BTreeMap),
                ("BTreeSet", BuiltinTypeTarget::BTreeSet),
                ("HashMap", BuiltinTypeTarget::HashMap),
                ("HashSet", BuiltinTypeTarget::HashSet),
            ] {
                self.modules[mod_id.0].imported_types.insert(n.to_string(), (ResolvedTypeTarget::Builtin(bt), is_reexport));
                self.modules[mod_id.0].imported_mods.insert(n.to_string(), (ResolvedModTarget::BuiltinEnum(bt), is_reexport));
            }
            return true;
        }
        if segs == ["tine_std", "error"] {
            self.modules[mod_id.0].imported_types.insert("TineError".to_string(), (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineError), is_reexport));
            self.modules[mod_id.0].imported_types.insert("Result".to_string(), (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineResultAlias), is_reexport));
            self.modules[mod_id.0].imported_mods.insert("TineError".to_string(), (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::TineError), is_reexport));
            return true;
        }
        if segs == ["std", "cmp"] || segs == ["core", "cmp"] {
            self.modules[mod_id.0].imported_types.insert("Ordering".to_string(), (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Ordering), is_reexport));
            self.modules[mod_id.0].imported_mods.insert("Ordering".to_string(), (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Ordering), is_reexport));
            return true;
        }
        if segs == ["std", "fmt"] || segs == ["core", "fmt"] {
            for (n, bt) in [
                ("Formatter", BuiltinTypeTarget::FmtFormatter),
                ("Error", BuiltinTypeTarget::FmtError),
                ("Alignment", BuiltinTypeTarget::FmtAlignment),
                ("Result", BuiltinTypeTarget::FmtResult),
                ("DebugStruct", BuiltinTypeTarget::FmtDebugStruct),
                ("DebugTuple", BuiltinTypeTarget::FmtDebugTuple),
                ("DebugList", BuiltinTypeTarget::FmtDebugList),
                ("DebugSet", BuiltinTypeTarget::FmtDebugSet),
                ("DebugMap", BuiltinTypeTarget::FmtDebugMap),
            ] {
                self.modules[mod_id.0]
                    .imported_types
                    .insert(n.to_string(), (ResolvedTypeTarget::Builtin(bt), is_reexport));
            }
            self.modules[mod_id.0].imported_values.insert(
                "Error".to_string(),
                (
                    ResolvedValueTarget::BuiltinVariant {
                        kind: BuiltinVariantRef::FmtError,
                    },
                    is_reexport,
                ),
            );
            self.modules[mod_id.0].imported_mods.insert(
                "Alignment".to_string(),
                (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::FmtAlignment), is_reexport),
            );
            for (n, tr) in [
                ("Display", BuiltinTrait::Display),
                ("Debug", BuiltinTrait::Debug),
                ("Write", BuiltinTrait::FmtWrite),
            ] {
                self.modules[mod_id.0]
                    .imported_traits
                    .insert(n.to_string(), (ResolvedTraitTarget::Builtin(tr), is_reexport));
            }
            return true;
        }
        if segs == ["std", "rc"] || segs == ["core", "rc"] {
            for (n, bt) in [
                ("Rc", BuiltinTypeTarget::Rc),
                ("Weak", BuiltinTypeTarget::Weak),
            ] {
                self.modules[mod_id.0]
                    .imported_types
                    .insert(n.to_string(), (ResolvedTypeTarget::Builtin(bt), is_reexport));
                self.modules[mod_id.0]
                    .imported_mods
                    .insert(n.to_string(), (ResolvedModTarget::BuiltinEnum(bt), is_reexport));
            }
            return true;
        }
        if segs == ["std", "cell"] || segs == ["core", "cell"] {
            for (n, bt) in [
                ("RefCell", BuiltinTypeTarget::RefCell),
                ("Cell", BuiltinTypeTarget::Cell),
                ("Ref", BuiltinTypeTarget::Ref),
                ("RefMut", BuiltinTypeTarget::RefMut),
                ("BorrowError", BuiltinTypeTarget::BorrowError),
                ("BorrowMutError", BuiltinTypeTarget::BorrowMutError),
            ] {
                self.modules[mod_id.0]
                    .imported_types
                    .insert(n.to_string(), (ResolvedTypeTarget::Builtin(bt), is_reexport));
                self.modules[mod_id.0]
                    .imported_mods
                    .insert(n.to_string(), (ResolvedModTarget::BuiltinEnum(bt), is_reexport));
            }
            return true;
        }
        if segs == ["std", "ops"] || segs == ["core", "ops"] {
            for tr in [
                BuiltinTrait::Add,
                BuiltinTrait::Sub,
                BuiltinTrait::Mul,
                BuiltinTrait::Div,
                BuiltinTrait::Rem,
                BuiltinTrait::Neg,
                BuiltinTrait::Not,
                BuiltinTrait::BitAnd,
                BuiltinTrait::BitOr,
                BuiltinTrait::BitXor,
                BuiltinTrait::Shl,
                BuiltinTrait::Shr,
                BuiltinTrait::AddAssign,
                BuiltinTrait::SubAssign,
                BuiltinTrait::MulAssign,
                BuiltinTrait::DivAssign,
                BuiltinTrait::RemAssign,
                BuiltinTrait::BitAndAssign,
                BuiltinTrait::BitOrAssign,
                BuiltinTrait::BitXorAssign,
                BuiltinTrait::ShlAssign,
                BuiltinTrait::ShrAssign,
                BuiltinTrait::Index,
                BuiltinTrait::IndexMut,
                BuiltinTrait::Deref,
                BuiltinTrait::DerefMut,
            ] {
                self.modules[mod_id.0]
                    .imported_traits
                    .insert(tr.name().to_string(), (ResolvedTraitTarget::Builtin(tr), is_reexport));
            }
            return true;
        }
        if segs == ["std", "iter"] || segs == ["core", "iter"] {
            for tr in [
                BuiltinTrait::Iterator,
                BuiltinTrait::IntoIterator,
                BuiltinTrait::FromIterator,
                BuiltinTrait::DoubleEndedIterator,
                BuiltinTrait::ExactSizeIterator,
            ] {
                self.modules[mod_id.0]
                    .imported_traits
                    .insert(tr.name().to_string(), (ResolvedTraitTarget::Builtin(tr), is_reexport));
            }
            for f in ["once", "repeat", "empty", "from_fn", "successors"] {
                self.modules[mod_id.0].imported_values.insert(
                    f.to_string(),
                    (ResolvedValueTarget::BuiltinFn(format!("std::iter::{f}")), is_reexport),
                );
            }
            return true;
        }
        if segs == ["std", "error"] || segs == ["core", "error"] {
            self.modules[mod_id.0].imported_traits.insert(
                "Error".to_string(),
                (ResolvedTraitTarget::Builtin(BuiltinTrait::Error), is_reexport),
            );
            return true;
        }
        if segs == ["std", "future"] || segs == ["core", "future"] {
            for tr in [BuiltinTrait::Future, BuiltinTrait::IntoFuture] {
                self.modules[mod_id.0]
                    .imported_traits
                    .insert(tr.name().to_string(), (ResolvedTraitTarget::Builtin(tr), is_reexport));
            }
            return true;
        }

        if let Some(target_mod) = self.resolve_module_path(mod_id, segs, span, emit_errors, diags) {
            match target_mod {
                ResolvedModTarget::UserMod(target_id) => {
                    let can_see_priv = self.is_visible(mod_id, target_id, false);
                    let src = self.modules[target_id.0].clone();
                    for (name, &(sid, is_pub)) in &src.structs {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_types.insert(name.clone(), (ResolvedTypeTarget::Struct(sid), is_reexport));
                            if !matches!(self.structs[sid.0].kind, RawStructKind::Named(_)) {
                                self.modules[mod_id.0].imported_values.insert(name.clone(), (ResolvedValueTarget::StructCtor(sid), is_reexport));
                            }
                        }
                    }
                    for (name, &(eid, is_pub)) in &src.enums {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_types.insert(name.clone(), (ResolvedTypeTarget::Enum(eid), is_reexport));
                            self.modules[mod_id.0].imported_mods.insert(name.clone(), (ResolvedModTarget::EnumType(eid), is_reexport));
                        }
                    }
                    for (name, &(tid, is_pub)) in &src.traits {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_traits.insert(name.clone(), (ResolvedTraitTarget::User(tid), is_reexport));
                        }
                    }
                    for (name, &(tid, is_pub)) in &src.type_aliases {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_types.insert(name.clone(), (ResolvedTypeTarget::TypeAlias(tid), is_reexport));
                        }
                    }
                    for (name, &(fid, is_pub)) in &src.fns {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_values.insert(name.clone(), (ResolvedValueTarget::Fn(fid), is_reexport));
                        }
                    }
                    for (name, &(cid, is_pub)) in &src.consts {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_values.insert(name.clone(), (ResolvedValueTarget::Const(cid), is_reexport));
                        }
                    }
                    for (name, &(sub_id, is_pub)) in &src.submods {
                        if is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_mods.insert(name.clone(), (ResolvedModTarget::UserMod(sub_id), is_reexport));
                        }
                    }
                    for (name, (tt, is_pub)) in &src.imported_types {
                        if *is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_types.insert(name.clone(), (tt.clone(), is_reexport));
                        }
                    }
                    for (name, (vt, is_pub)) in &src.imported_values {
                        if *is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_values.insert(name.clone(), (vt.clone(), is_reexport));
                        }
                    }
                    for (name, (tr, is_pub)) in &src.imported_traits {
                        if *is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_traits.insert(name.clone(), (tr.clone(), is_reexport));
                        }
                    }
                    for (name, (mt, is_pub)) in &src.imported_mods {
                        if *is_pub || can_see_priv {
                            self.modules[mod_id.0].imported_mods.insert(name.clone(), (mt.clone(), is_reexport));
                        }
                    }
                    return true;
                }
                ResolvedModTarget::EnumType(eid) => {
                    let variants = self.enums[eid.0].variants.clone();
                    for (idx, v) in variants.iter().enumerate() {
                        self.modules[mod_id.0].imported_values.insert(
                            v.name.clone(),
                            (ResolvedValueTarget::EnumVariant { enum_id: eid, variant_idx: idx }, is_reexport),
                        );
                    }
                    return true;
                }
                _ => {}
            }
        }
        false
    }

    #[allow(clippy::too_many_arguments)]
    fn import_single(
        &mut self,
        mod_id: ModuleId,
        segs: &[&str],
        bind_name: &str,
        is_reexport: bool,
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        // Check `lib::<mod>` direct import (`use lib::helper;`)
        if segs.len() == 2 && segs[0] == "lib" {
            if let Some(&lib_mod_id) = self.lib_roots.get(segs[1]) {
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::UserMod(lib_mod_id), is_reexport),
                );
                return true;
            }
            return false;
        }
        if segs.len() == 1 && segs[0] == "lib" {
            if emit_errors {
                diags.push(Diagnostic::new(
                    "T0101",
                    "cannot import `lib` directly; specify a module `lib::<name>`",
                    span,
                ));
            }
            return false;
        }

        // Check `tine_std` submodules & items
        if segs[0] == "tine_std" {
            return self.import_tine_std(mod_id, &segs[1..], bind_name, is_reexport, span, emit_errors, diags);
        }
        if segs[0] == "std" || segs[0] == "core" {
            return self.import_std(mod_id, &segs[1..], bind_name, is_reexport, span, emit_errors, diags);
        }

        let Some((parent_segs, leaf)) = segs.split_last().map(|(l, p)| (p, *l)) else {
            return false;
        };

        if parent_segs.is_empty() {
            // Single segment `use Foo;` — look up in current module
            return self.bind_from_module(mod_id, mod_id, leaf, bind_name, is_reexport, span, emit_errors, diags);
        }

        let Some(parent_target) =
            self.resolve_module_path(mod_id, parent_segs, span, emit_errors, diags)
        else {
            return false;
        };

        match parent_target {
            ResolvedModTarget::UserMod(target_mod) => {
                self.bind_from_module(mod_id, target_mod, leaf, bind_name, is_reexport, span, emit_errors, diags)
            }
            ResolvedModTarget::EnumType(eid) => {
                if let Some((vidx, _)) = self.enums[eid.0]
                    .variants
                    .iter()
                    .enumerate()
                    .find(|(_, v)| v.name == leaf)
                {
                    self.modules[mod_id.0].imported_values.insert(
                        bind_name.to_string(),
                        (
                            ResolvedValueTarget::EnumVariant {
                                enum_id: eid,
                                variant_idx: vidx,
                            },
                            is_reexport,
                        ),
                    );
                    true
                } else {
                    if emit_errors {
                        diags.push(Diagnostic::new(
                            "T0101",
                            format!("enum variant `{leaf}` not found"),
                            span,
                        ));
                    }
                    false
                }
            }
            ResolvedModTarget::BuiltinEnum(bt) => {
                if let Some(val) = lookup_builtin_enum_variant(bt, leaf) {
                    self.modules[mod_id.0]
                        .imported_values
                        .insert(bind_name.to_string(), (val, is_reexport));
                    true
                } else {
                    if emit_errors {
                        diags.push(Diagnostic::new(
                            "T0101",
                            format!("variant `{leaf}` not found"),
                            span,
                        ));
                    }
                    false
                }
            }
            ResolvedModTarget::StdMod(prefix) => {
                let full = format!("{prefix}::{leaf}");
                self.import_tine_std_by_full_path(
                    mod_id,
                    &full,
                    bind_name,
                    is_reexport,
                    span,
                    emit_errors,
                    diags,
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn import_tine_std(
        &mut self,
        mod_id: ModuleId,
        rest: &[&str],
        bind_name: &str,
        is_reexport: bool,
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        if rest.len() == 1 {
            match rest[0] {
                "json" | "regex" | "diff" | "path" | "csv" | "hash" | "collections" | "error"
                | "cx" | "prelude" => {
                    self.modules[mod_id.0].imported_mods.insert(
                        bind_name.to_string(),
                        (
                            ResolvedModTarget::StdMod(format!("tine_std::{}", rest[0])),
                            is_reexport,
                        ),
                    );
                    return true;
                }
                "Result" => {
                    self.modules[mod_id.0].imported_types.insert(
                        bind_name.to_string(),
                        (
                            ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineResultAlias),
                            is_reexport,
                        ),
                    );
                    return true;
                }
                "TineError" => {
                    self.modules[mod_id.0].imported_types.insert(
                        bind_name.to_string(),
                        (
                            ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineError),
                            is_reexport,
                        ),
                    );
                    self.modules[mod_id.0].imported_mods.insert(
                        bind_name.to_string(),
                        (
                            ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::TineError),
                            is_reexport,
                        ),
                    );
                    return true;
                }
                _ => {}
            }
        }
        let full = format!("tine_std::{}", rest.join("::"));
        self.import_tine_std_by_full_path(
            mod_id,
            &full,
            bind_name,
            is_reexport,
            span,
            emit_errors,
            diags,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn import_tine_std_by_full_path(
        &mut self,
        mod_id: ModuleId,
        full: &str,
        bind_name: &str,
        is_reexport: bool,
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        if builtins().std_module_fns.contains_key(full) {
            self.modules[mod_id.0].imported_values.insert(
                bind_name.to_string(),
                (ResolvedValueTarget::BuiltinFn(full.to_string()), is_reexport),
            );
            return true;
        }
        match full {
            "tine_std::json::Value" | "tine_std::prelude::JsonValue" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::JsonValue),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::JsonValue),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::json::TineJson" | "tine_std::prelude::TineJson" => {
                self.modules[mod_id.0].imported_traits.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTraitTarget::Builtin(BuiltinTrait::TineJson),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::regex::Regex" | "tine_std::prelude::Regex" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Regex), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Regex),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::regex::Match" | "tine_std::prelude::Match" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RegexMatch),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::regex::Captures" | "tine_std::prelude::Captures" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Captures),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::diff::DiffTag" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::DiffTag),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::DiffTag),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::diff::DiffLine" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::DiffLine),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::error::TineError" | "tine_std::prelude::TineError" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineError),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::TineError),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::error::Result" | "tine_std::prelude::Result" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineResultAlias),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::collections::BTreeMap" | "tine_std::prelude::BTreeMap" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BTreeMap),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::BTreeMap),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::collections::BTreeSet" | "tine_std::prelude::BTreeSet" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BTreeSet),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::BTreeSet),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::collections::HashMap" | "tine_std::prelude::HashMap" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::HashMap),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::HashMap),
                        is_reexport,
                    ),
                );
                true
            }
            "tine_std::collections::HashSet" | "tine_std::prelude::HashSet" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::HashSet),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::HashSet),
                        is_reexport,
                    ),
                );
                true
            }
            _ => {
                if let Some(leaf) = full.strip_prefix("tine_std::cx::").or_else(|| full.strip_prefix("tine_std::prelude::"))
                    && let Some(cap) = CapTyKind::from_name(leaf)
                {
                    self.modules[mod_id.0].imported_types.insert(
                        bind_name.to_string(),
                        (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cap(cap)), is_reexport),
                    );
                    self.modules[mod_id.0].imported_mods.insert(
                        bind_name.to_string(),
                        (
                            ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Cap(cap)),
                            is_reexport,
                        ),
                    );
                    return true;
                }
                if emit_errors {
                    diags.push(Diagnostic::new(
                        "T0101",
                        format!("unresolved `tine_std` import `{full}`"),
                        span,
                    ));
                }
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn import_std(
        &mut self,
        mod_id: ModuleId,
        rest: &[&str],
        bind_name: &str,
        is_reexport: bool,
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        let joined = rest.join("::");
        match joined.as_str() {
            "collections::BTreeMap" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BTreeMap),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::BTreeMap),
                        is_reexport,
                    ),
                );
                true
            }
            "collections::BTreeSet" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BTreeSet),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::BTreeSet),
                        is_reexport,
                    ),
                );
                true
            }
            "cmp::Ordering" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (
                        ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Ordering),
                        is_reexport,
                    ),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (
                        ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Ordering),
                        is_reexport,
                    ),
                );
                true
            }
            "vec::Vec" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Vec), is_reexport),
                );
                true
            }
            "string::String" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::String), is_reexport),
                );
                true
            }
            "boxed::Box" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Box), is_reexport),
                );
                true
            }
            "option::Option" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Option), is_reexport),
                );
                true
            }
            "result::Result" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Result), is_reexport),
                );
                true
            }
            "fmt::Formatter" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtFormatter), is_reexport),
                );
                true
            }
            "fmt::Error" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtError), is_reexport),
                );
                self.modules[mod_id.0].imported_values.insert(
                    bind_name.to_string(),
                    (
                        ResolvedValueTarget::BuiltinVariant {
                            kind: BuiltinVariantRef::FmtError,
                        },
                        is_reexport,
                    ),
                );
                true
            }
            "fmt::Alignment" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtAlignment), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::FmtAlignment), is_reexport),
                );
                true
            }
            "fmt::Result" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtResult), is_reexport),
                );
                true
            }
            "fmt::DebugStruct" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugStruct), is_reexport),
                );
                true
            }
            "fmt::DebugTuple" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugTuple), is_reexport),
                );
                true
            }
            "fmt::DebugList" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugList), is_reexport),
                );
                true
            }
            "fmt::DebugSet" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugSet), is_reexport),
                );
                true
            }
            "fmt::DebugMap" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugMap), is_reexport),
                );
                true
            }
            "iter::once" | "iter::repeat" | "iter::empty" | "iter::from_fn"
            | "iter::successors" => {
                self.modules[mod_id.0].imported_values.insert(
                    bind_name.to_string(),
                    (ResolvedValueTarget::BuiltinFn(format!("std::{joined}")), is_reexport),
                );
                true
            }
            "assert_matches" | "matches" => true,
            "fmt" | "cmp" | "collections" | "iter" | "ops" | "error" | "rc" | "cell" | "future" => {
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::StdMod(format!("std::{joined}")), is_reexport),
                );
                true
            }
            "rc::Rc" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Rc), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Rc), is_reexport),
                );
                true
            }
            "rc::Weak" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Weak), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Weak), is_reexport),
                );
                true
            }
            "cell::RefCell" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RefCell), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::RefCell), is_reexport),
                );
                true
            }
            "cell::Cell" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cell), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Cell), is_reexport),
                );
                true
            }
            "cell::Ref" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Ref), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::Ref), is_reexport),
                );
                true
            }
            "cell::RefMut" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RefMut), is_reexport),
                );
                self.modules[mod_id.0].imported_mods.insert(
                    bind_name.to_string(),
                    (ResolvedModTarget::BuiltinEnum(BuiltinTypeTarget::RefMut), is_reexport),
                );
                true
            }
            "cell::BorrowError" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BorrowError), is_reexport),
                );
                true
            }
            "cell::BorrowMutError" => {
                self.modules[mod_id.0].imported_types.insert(
                    bind_name.to_string(),
                    (ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BorrowMutError), is_reexport),
                );
                true
            }
            _ => {
                let trait_hit = match joined.as_str() {
                    "fmt::Display" => Some(BuiltinTrait::Display),
                    "fmt::Debug" => Some(BuiltinTrait::Debug),
                    "fmt::Write" => Some(BuiltinTrait::FmtWrite),
                    "error::Error" => Some(BuiltinTrait::Error),
                    "future::Future" => Some(BuiltinTrait::Future),
                    "future::IntoFuture" => Some(BuiltinTrait::IntoFuture),
                    "cmp::PartialEq" => Some(BuiltinTrait::PartialEq),
                    "cmp::Eq" => Some(BuiltinTrait::Eq),
                    "cmp::PartialOrd" => Some(BuiltinTrait::PartialOrd),
                    "cmp::Ord" => Some(BuiltinTrait::Ord),
                    "clone::Clone" => Some(BuiltinTrait::Clone),
                    "marker::Copy" => Some(BuiltinTrait::Copy),
                    "default::Default" => Some(BuiltinTrait::Default),
                    "hash::Hash" => Some(BuiltinTrait::Hash),
                    "convert::From" => Some(BuiltinTrait::From),
                    "convert::Into" => Some(BuiltinTrait::Into),
                    "str::FromStr" => Some(BuiltinTrait::FromStr),
                    "string::ToString" => Some(BuiltinTrait::ToString),
                    "iter::Iterator" => Some(BuiltinTrait::Iterator),
                    "iter::IntoIterator" => Some(BuiltinTrait::IntoIterator),
                    "iter::FromIterator" => Some(BuiltinTrait::FromIterator),
                    "iter::DoubleEndedIterator" => Some(BuiltinTrait::DoubleEndedIterator),
                    "iter::ExactSizeIterator" => Some(BuiltinTrait::ExactSizeIterator),
                    "ops::Add" | "ops::Sub" | "ops::Mul" | "ops::Div" | "ops::Rem"
                    | "ops::Neg" | "ops::Not" | "ops::BitAnd" | "ops::BitOr" | "ops::BitXor"
                    | "ops::Shl" | "ops::Shr" | "ops::AddAssign" | "ops::SubAssign"
                    | "ops::MulAssign" | "ops::DivAssign" | "ops::RemAssign"
                    | "ops::BitAndAssign" | "ops::BitOrAssign" | "ops::BitXorAssign"
                    | "ops::ShlAssign" | "ops::ShrAssign" | "ops::Index" | "ops::IndexMut"
                    | "ops::Deref" | "ops::DerefMut" => {
                        BuiltinTrait::from_name(rest.last().copied().unwrap_or(""))
                    }
                    _ => None,
                };
                if let Some(bt) = trait_hit {
                    self.modules[mod_id.0].imported_traits.insert(
                        bind_name.to_string(),
                        (ResolvedTraitTarget::Builtin(bt), is_reexport),
                    );
                    return true;
                }
                if emit_errors {
                    diags.push(Diagnostic::new(
                        "T0101",
                        format!("unsupported `std` import `std::{joined}`"),
                        span,
                    ));
                }
                false
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn bind_from_module(
        &mut self,
        dest_mod: ModuleId,
        src_mod: ModuleId,
        leaf: &str,
        bind_name: &str,
        is_reexport: bool,
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> bool {
        let mut found_any = false;
        let can_see_priv = self.is_visible(dest_mod, src_mod, false);
        let src = self.modules[src_mod.0].clone();

        if let Some(&(sid, is_pub)) = src.structs.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_types
                    .insert(bind_name.to_string(), (ResolvedTypeTarget::Struct(sid), is_reexport));
                if !matches!(self.structs[sid.0].kind, RawStructKind::Named(_)) {
                    self.modules[dest_mod.0]
                        .imported_values
                        .insert(bind_name.to_string(), (ResolvedValueTarget::StructCtor(sid), is_reexport));
                }
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new(
                    "T0104",
                    format!("struct `{leaf}` is private"),
                    span,
                ));
                return false;
            }
        }
        if let Some(&(eid, is_pub)) = src.enums.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_types
                    .insert(bind_name.to_string(), (ResolvedTypeTarget::Enum(eid), is_reexport));
                self.modules[dest_mod.0]
                    .imported_mods
                    .insert(bind_name.to_string(), (ResolvedModTarget::EnumType(eid), is_reexport));
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new(
                    "T0104",
                    format!("enum `{leaf}` is private"),
                    span,
                ));
                return false;
            }
        }
        if let Some(&(tid, is_pub)) = src.traits.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_traits
                    .insert(bind_name.to_string(), (ResolvedTraitTarget::User(tid), is_reexport));
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new("T0104", format!("trait `{leaf}` is private"), span));
                return false;
            }
        }
        if let Some(&(tid, is_pub)) = src.type_aliases.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_types
                    .insert(bind_name.to_string(), (ResolvedTypeTarget::TypeAlias(tid), is_reexport));
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new("T0104", format!("type alias `{leaf}` is private"), span));
                return false;
            }
        }
        if let Some(&(fid, is_pub)) = src.fns.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_values
                    .insert(bind_name.to_string(), (ResolvedValueTarget::Fn(fid), is_reexport));
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new("T0104", format!("function `{leaf}` is private"), span));
                return false;
            }
        }
        if let Some(&(cid, is_pub)) = src.consts.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_values
                    .insert(bind_name.to_string(), (ResolvedValueTarget::Const(cid), is_reexport));
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new("T0104", format!("constant `{leaf}` is private"), span));
                return false;
            }
        }
        if let Some(&(sub_id, is_pub)) = src.submods.get(leaf) {
            if is_pub || can_see_priv {
                self.modules[dest_mod.0]
                    .imported_mods
                    .insert(bind_name.to_string(), (ResolvedModTarget::UserMod(sub_id), is_reexport));
                found_any = true;
            } else if emit_errors {
                diags.push(Diagnostic::new("T0104", format!("module `{leaf}` is private"), span));
                return false;
            }
        }

        // Also check re-exports in `src_mod`
        if !found_any {
            let mut saw_private = false;
            if let Some((t, is_pub)) = src.imported_types.get(leaf) {
                if *is_pub || can_see_priv {
                    self.modules[dest_mod.0]
                        .imported_types
                        .insert(bind_name.to_string(), (t.clone(), is_reexport));
                    found_any = true;
                } else {
                    saw_private = true;
                }
            }
            if let Some((v, is_pub)) = src.imported_values.get(leaf) {
                if *is_pub || can_see_priv {
                    self.modules[dest_mod.0]
                        .imported_values
                        .insert(bind_name.to_string(), (v.clone(), is_reexport));
                    found_any = true;
                } else {
                    saw_private = true;
                }
            }
            if let Some((tr, is_pub)) = src.imported_traits.get(leaf) {
                if *is_pub || can_see_priv {
                    self.modules[dest_mod.0]
                        .imported_traits
                        .insert(bind_name.to_string(), (tr.clone(), is_reexport));
                    found_any = true;
                } else {
                    saw_private = true;
                }
            }
            if let Some((m, is_pub)) = src.imported_mods.get(leaf) {
                if *is_pub || can_see_priv {
                    self.modules[dest_mod.0]
                        .imported_mods
                        .insert(bind_name.to_string(), (m.clone(), is_reexport));
                    found_any = true;
                } else {
                    saw_private = true;
                }
            }
            if !found_any && saw_private && emit_errors {
                diags.push(Diagnostic::new(
                    "T0104",
                    format!("item `{leaf}` is private"),
                    span,
                ));
                return false;
            }
        }

        if !found_any && emit_errors {
            diags.push(Diagnostic::new(
                "T0101",
                format!("unresolved import `{leaf}` in module `{}`", src.name),
                span,
            ));
        }
        found_any
    }

    pub fn is_visible(&self, from_mod: ModuleId, target_mod: ModuleId, target_is_pub: bool) -> bool {
        if target_is_pub || from_mod == target_mod {
            return true;
        }
        // In Rust, child modules can see private items of ancestor modules within the same crate.
        if self.modules[from_mod.0].crate_root != self.modules[target_mod.0].crate_root {
            return false;
        }
        let mut cur = self.modules[from_mod.0].parent;
        while let Some(p) = cur {
            if p == target_mod {
                return true;
            }
            cur = self.modules[p.0].parent;
        }
        false
    }

    pub fn resolve_module_path(
        &self,
        from_mod: ModuleId,
        segs: &[&str],
        span: Span,
        emit_errors: bool,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<ResolvedModTarget> {
        if segs.is_empty() {
            return Some(ResolvedModTarget::UserMod(from_mod));
        }
        let mut idx;
        let mut cur: ResolvedModTarget = match segs[0] {
            "crate" => {
                idx = 1;
                ResolvedModTarget::UserMod(self.modules[from_mod.0].crate_root)
            }
            "self" => {
                idx = 1;
                ResolvedModTarget::UserMod(from_mod)
            }
            "super" => {
                idx = 1;
                let Some(parent) = self.modules[from_mod.0].parent else {
                    if emit_errors {
                        diags.push(Diagnostic::new(
                            "T0101",
                            "too many leading `super` keywords",
                            span,
                        ));
                    }
                    return None;
                };
                ResolvedModTarget::UserMod(parent)
            }
            "lib" => {
                if segs.len() < 2 {
                    if emit_errors {
                        diags.push(Diagnostic::new(
                            "T0101",
                            "expected library module name after `lib::`",
                            span,
                        ));
                    }
                    return None;
                }
                let mod_name = segs[1];
                idx = 2;
                let &lib_id = self.lib_roots.get(mod_name)?;
                ResolvedModTarget::UserMod(lib_id)
            }
            "tine_std" => {
                return Some(ResolvedModTarget::StdMod(segs.join("::")));
            }
            "std" | "core" => {
                return Some(ResolvedModTarget::StdMod(format!("std::{}", segs[1..].join("::"))));
            }
            first => {
                idx = 1;
                if let Some(&(sub, _)) = self.modules[from_mod.0].submods.get(first) {
                    ResolvedModTarget::UserMod(sub)
                } else if let Some(&(eid, _)) = self.modules[from_mod.0].enums.get(first) {
                    ResolvedModTarget::EnumType(eid)
                } else if let Some((imp, _)) = self.modules[from_mod.0].imported_mods.get(first) {
                    imp.clone()
                } else if let Some(bt) = lookup_builtin_type_name(first, self.modules[from_mod.0].has_prelude) {
                    ResolvedModTarget::BuiltinEnum(bt)
                } else {
                    if emit_errors {
                        diags.push(Diagnostic::new(
                            "T0101",
                            format!("unresolved module or type `{first}`"),
                            span,
                        ));
                    }
                    return None;
                }
            }
        };

        while idx < segs.len() {
            let seg = segs[idx];
            idx += 1;
            match cur {
                ResolvedModTarget::UserMod(m) => {
                    if seg == "super" {
                        cur = ResolvedModTarget::UserMod(self.modules[m.0].parent?);
                        continue;
                    }
                    let can_see_priv = self.is_visible(from_mod, m, false);
                    if let Some(&(sub, is_pub)) = self.modules[m.0].submods.get(seg) {
                        if !is_pub && !can_see_priv {
                            if emit_errors {
                                diags.push(Diagnostic::new("T0104", format!("module `{seg}` is private"), span));
                            }
                            return None;
                        }
                        cur = ResolvedModTarget::UserMod(sub);
                    } else if let Some(&(eid, is_pub)) = self.modules[m.0].enums.get(seg) {
                        if !is_pub && !can_see_priv {
                            if emit_errors {
                                diags.push(Diagnostic::new("T0104", format!("enum `{seg}` is private"), span));
                            }
                            return None;
                        }
                        cur = ResolvedModTarget::EnumType(eid);
                    } else if let Some((imp, is_pub)) = self.modules[m.0].imported_mods.get(seg) {
                        if !*is_pub && !can_see_priv {
                            if emit_errors {
                                diags.push(Diagnostic::new("T0104", format!("item `{seg}` is private"), span));
                            }
                            return None;
                        }
                        cur = imp.clone();
                    } else {
                        if emit_errors {
                            diags.push(Diagnostic::new(
                                "T0101",
                                format!("unresolved path segment `{seg}`"),
                                span,
                            ));
                        }
                        return None;
                    }
                }
                ResolvedModTarget::StdMod(prefix) => {
                    cur = ResolvedModTarget::StdMod(format!("{prefix}::{seg}"));
                }
                _ => {
                    if emit_errors {
                        diags.push(Diagnostic::new(
                            "T0101",
                            format!("unexpected path segment `{seg}`"),
                            span,
                        ));
                    }
                    return None;
                }
            }
        }
        Some(cur)
    }

    pub fn resolve_type_path(
        &self,
        mod_id: ModuleId,
        path: &Path,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        diags: &mut Vec<Diagnostic>,
    ) -> InferTy {
        self.resolve_type_path_with_assoc(mod_id, path, generic_params, self_ty, None, diags)
    }

    pub fn resolve_type_path_with_assoc(
        &self,
        mod_id: ModuleId,
        path: &Path,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        assoc_types: Option<&BTreeMap<String, InferTy>>,
        diags: &mut Vec<Diagnostic>,
    ) -> InferTy {
        if let Some(qs) = &path.qualified_self {
            let _ = self.resolve_ty_with_assoc(
                mod_id,
                &qs.ty,
                generic_params,
                self_ty,
                assoc_types,
                diags,
            );
            diags.push(Diagnostic::new(
                "T0014",
                format!(
                    "qualified associated type path `{}` is not supported in Tine",
                    path.joined_names()
                ),
                path.span,
            ));
            return InferTy::Error;
        }
        let segs: Vec<&str> = path.segments.iter().map(|s| s.ident.as_str()).collect();
        if segs.is_empty() {
            return InferTy::Error;
        }
        if segs.len() == 1 && !path.leading_colon {
            let name = segs[0];
            if name == "Self" {
                return self_ty.cloned().unwrap_or(InferTy::SelfTy);
            }
            if let Some(gp) = generic_params.iter().find(|g| g.name == name) {
                return InferTy::GenericParam {
                    index: gp.index,
                    name: gp.name.clone(),
                };
            }
        }
        if segs.len() == 2 && !path.leading_colon && segs[0] == "Self" {
            let assoc = segs[1];
            if let Some(map) = assoc_types
                && let Some(ty) = map.get(assoc)
            {
                return ty.clone();
            }
            diags.push(Diagnostic::new(
                "T0101",
                format!("associated type `Self::{assoc}` not found in this scope"),
                path.span,
            ));
            return InferTy::Error;
        }

        let target = if segs.len() == 1 && !path.leading_colon {
            let name = segs[0];
            if let Some(&(sid, _)) = self.modules[mod_id.0].structs.get(name) {
                Some(ResolvedTypeTarget::Struct(sid))
            } else if let Some(&(eid, _)) = self.modules[mod_id.0].enums.get(name) {
                Some(ResolvedTypeTarget::Enum(eid))
            } else if let Some(&(tid, _)) = self.modules[mod_id.0].type_aliases.get(name) {
                Some(ResolvedTypeTarget::TypeAlias(tid))
            } else if let Some((imp, _)) = self.modules[mod_id.0].imported_types.get(name) {
                Some(imp.clone())
            } else {
                lookup_builtin_type_name(name, self.modules[mod_id.0].has_prelude)
                    .map(ResolvedTypeTarget::Builtin)
            }
        } else {
            let (parent_segs, leaf) = (&segs[..segs.len() - 1], segs[segs.len() - 1]);
            match self.resolve_module_path(mod_id, parent_segs, path.span, true, diags) {
                Some(ResolvedModTarget::UserMod(m)) => {
                    let can_see_priv = self.is_visible(mod_id, m, false);
                    if let Some(&(sid, is_pub)) = self.modules[m.0].structs.get(leaf) {
                        if !is_pub && !can_see_priv {
                            diags.push(Diagnostic::new("T0104", format!("struct `{leaf}` is private"), path.span));
                        }
                        Some(ResolvedTypeTarget::Struct(sid))
                    } else if let Some(&(eid, is_pub)) = self.modules[m.0].enums.get(leaf) {
                        if !is_pub && !can_see_priv {
                            diags.push(Diagnostic::new("T0104", format!("enum `{leaf}` is private"), path.span));
                        }
                        Some(ResolvedTypeTarget::Enum(eid))
                    } else if let Some(&(tid, is_pub)) = self.modules[m.0].type_aliases.get(leaf) {
                        if !is_pub && !can_see_priv {
                            diags.push(Diagnostic::new("T0104", format!("type alias `{leaf}` is private"), path.span));
                        }
                        Some(ResolvedTypeTarget::TypeAlias(tid))
                    } else if let Some((imp, is_pub)) = self.modules[m.0].imported_types.get(leaf) {
                        if !*is_pub && !can_see_priv {
                            diags.push(Diagnostic::new("T0104", format!("type `{leaf}` is private"), path.span));
                        }
                        Some(imp.clone())
                    } else {
                        None
                    }
                }
                Some(ResolvedModTarget::StdMod(prefix)) => {
                    let full = format!("{prefix}::{leaf}");
                    match full.as_str() {
                        "tine_std::json::Value" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::JsonValue)),
                        "tine_std::regex::Regex" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Regex)),
                        "tine_std::regex::Match" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RegexMatch)),
                        "tine_std::regex::Captures" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Captures)),
                        "tine_std::diff::DiffTag" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::DiffTag)),
                        "tine_std::diff::DiffLine" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::DiffLine)),
                        "tine_std::error::TineError" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineError)),
                        "tine_std::error::Result" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::TineResultAlias)),
                        "tine_std::collections::BTreeMap" | "std::collections::BTreeMap" => {
                            Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BTreeMap))
                        }
                        "tine_std::collections::BTreeSet" | "std::collections::BTreeSet" => {
                            Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BTreeSet))
                        }
                        "tine_std::collections::HashMap" => {
                            Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::HashMap))
                        }
                        "tine_std::collections::HashSet" => {
                            Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::HashSet))
                        }
                        "std::cmp::Ordering" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Ordering)),
                        "std::vec::Vec" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Vec)),
                        "std::string::String" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::String)),
                        "std::boxed::Box" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Box)),
                        "std::option::Option" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Option)),
                        "std::result::Result" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Result)),
                        "std::fmt::Formatter" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtFormatter)),
                        "std::fmt::Error" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtError)),
                        "std::fmt::Alignment" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtAlignment)),
                        "std::fmt::Result" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtResult)),
                        "std::fmt::DebugStruct" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugStruct)),
                        "std::fmt::DebugTuple" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugTuple)),
                        "std::fmt::DebugList" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugList)),
                        "std::fmt::DebugSet" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugSet)),
                        "std::fmt::DebugMap" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::FmtDebugMap)),
                        "std::rc::Rc" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Rc)),
                        "std::rc::Weak" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Weak)),
                        "std::cell::RefCell" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RefCell)),
                        "std::cell::Cell" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cell)),
                        "std::cell::Ref" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Ref)),
                        "std::cell::RefMut" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::RefMut)),
                        "std::cell::BorrowError" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BorrowError)),
                        "std::cell::BorrowMutError" => Some(ResolvedTypeTarget::Builtin(BuiltinTypeTarget::BorrowMutError)),
                        _ => leaf
                            .strip_prefix("")
                            .and_then(CapTyKind::from_name)
                            .filter(|_| prefix == "tine_std::cx" || prefix == "tine_std::prelude")
                            .map(|c| ResolvedTypeTarget::Builtin(BuiltinTypeTarget::Cap(c))),
                    }
                }
                _ => None,
            }
        };

        let Some(target) = target else {
            diags.push(Diagnostic::new(
                "T0101",
                format!("cannot find type `{}` in this scope", path.joined_names()),
                path.span,
            ));
            return InferTy::Error;
        };

        let last_seg = path.segments.last().unwrap();
        let type_args = self.resolve_segment_type_args_with_assoc(
            mod_id,
            last_seg,
            generic_params,
            self_ty,
            assoc_types,
            diags,
        );
        self.instantiate_type_target(target, type_args, path.span, diags)
    }

    fn resolve_segment_type_args(
        &self,
        mod_id: ModuleId,
        seg: &PathSegment,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        diags: &mut Vec<Diagnostic>,
    ) -> Vec<InferTy> {
        self.resolve_segment_type_args_with_assoc(mod_id, seg, generic_params, self_ty, None, diags)
    }

    fn resolve_segment_type_args_with_assoc(
        &self,
        mod_id: ModuleId,
        seg: &PathSegment,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        assoc_types: Option<&BTreeMap<String, InferTy>>,
        diags: &mut Vec<Diagnostic>,
    ) -> Vec<InferTy> {
        let Some(PathArgs::AngleBracketed { args, .. }) = &seg.args else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for a in args {
            if let GenericArg::Type(t) = a {
                out.push(self.resolve_ty_with_assoc(
                    mod_id,
                    t,
                    generic_params,
                    self_ty,
                    assoc_types,
                    diags,
                ));
            }
        }
        out
    }

    pub fn instantiate_type_target(
        &self,
        target: ResolvedTypeTarget,
        args: Vec<InferTy>,
        span: Span,
        diags: &mut Vec<Diagnostic>,
    ) -> InferTy {
        match target {
            ResolvedTypeTarget::Struct(sid) => {
                let expected = self.structs[sid.0].generic_params.len();
                if args.len() != expected && !args.is_empty() {
                    diags.push(Diagnostic::new(
                        "T0101",
                        format!(
                            "struct `{}` expects {expected} generic argument(s), found {}",
                            self.structs[sid.0].name,
                            args.len()
                        ),
                        span,
                    ));
                }
                InferTy::Struct { id: sid, args }
            }
            ResolvedTypeTarget::Enum(eid) => {
                let expected = self.enums[eid.0].generic_params.len();
                if args.len() != expected && !args.is_empty() {
                    diags.push(Diagnostic::new(
                        "T0101",
                        format!(
                            "enum `{}` expects {expected} generic argument(s), found {}",
                            self.enums[eid.0].name,
                            args.len()
                        ),
                        span,
                    ));
                }
                InferTy::Enum { id: eid, args }
            }
            ResolvedTypeTarget::TypeAlias(tid) => {
                let ta = &self.type_aliases[tid.0];
                let expected = ta.generic_params.len();
                if args.len() != expected {
                    diags.push(Diagnostic::new(
                        "T0101",
                        format!(
                            "type alias `{}` expects {expected} generic argument(s), found {}",
                            ta.name,
                            args.len()
                        ),
                        span,
                    ));
                }
                if let Some(body) = &ta.resolved_ty {
                    substitute_infer_ty(body, &args, None)
                } else {
                    InferTy::Error
                }
            }
            ResolvedTypeTarget::Builtin(bt) => match bt {
                BuiltinTypeTarget::Bool => InferTy::Bool,
                BuiltinTypeTarget::Char => InferTy::Char,
                BuiltinTypeTarget::I8 => InferTy::I8,
                BuiltinTypeTarget::I16 => InferTy::I16,
                BuiltinTypeTarget::I32 => InferTy::I32,
                BuiltinTypeTarget::I64 => InferTy::I64,
                BuiltinTypeTarget::I128 => InferTy::I128,
                BuiltinTypeTarget::Isize => InferTy::Isize,
                BuiltinTypeTarget::U8 => InferTy::U8,
                BuiltinTypeTarget::U16 => InferTy::U16,
                BuiltinTypeTarget::U32 => InferTy::U32,
                BuiltinTypeTarget::U64 => InferTy::U64,
                BuiltinTypeTarget::U128 => InferTy::U128,
                BuiltinTypeTarget::Usize => InferTy::Usize,
                BuiltinTypeTarget::F32 => InferTy::F32,
                BuiltinTypeTarget::F64 => InferTy::F64,
                BuiltinTypeTarget::Str => InferTy::Str,
                BuiltinTypeTarget::String => InferTy::String,
                BuiltinTypeTarget::Ordering => InferTy::Ordering,
                BuiltinTypeTarget::TineError => InferTy::TineError,
                BuiltinTypeTarget::JsonValue => InferTy::JsonValue,
                BuiltinTypeTarget::Regex => InferTy::Regex,
                BuiltinTypeTarget::RegexMatch => InferTy::RegexMatch,
                BuiltinTypeTarget::Captures => InferTy::Captures,
                BuiltinTypeTarget::DiffLine => InferTy::DiffLine,
                BuiltinTypeTarget::DiffTag => InferTy::DiffTag,
                BuiltinTypeTarget::FmtFormatter => InferTy::FmtFormatter,
                BuiltinTypeTarget::FmtError => InferTy::FmtError,
                BuiltinTypeTarget::FmtAlignment => InferTy::FmtAlignment,
                BuiltinTypeTarget::FmtResult => InferTy::Result {
                    ok: Box::new(InferTy::Unit),
                    err: Box::new(InferTy::FmtError),
                },
                BuiltinTypeTarget::FmtDebugStruct => InferTy::FmtDebugStruct,
                BuiltinTypeTarget::FmtDebugTuple => InferTy::FmtDebugTuple,
                BuiltinTypeTarget::FmtDebugList => InferTy::FmtDebugList,
                BuiltinTypeTarget::FmtDebugSet => InferTy::FmtDebugSet,
                BuiltinTypeTarget::FmtDebugMap => InferTy::FmtDebugMap,
                BuiltinTypeTarget::Cap(c) => InferTy::Cap(c),
                BuiltinTypeTarget::Vec => InferTy::Vec(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::Option => InferTy::Option(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::Box => InferTy::Box(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::Rc => InferTy::Rc(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::Weak => InferTy::Weak(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::RefCell => InferTy::RefCell(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::Cell => InferTy::Cell(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::Ref => InferTy::RefGuard {
                    mut_borrow: false,
                    inner: Box::new(args.into_iter().next().unwrap_or(InferTy::Error)),
                },
                BuiltinTypeTarget::RefMut => InferTy::RefGuard {
                    mut_borrow: true,
                    inner: Box::new(args.into_iter().next().unwrap_or(InferTy::Error)),
                },
                BuiltinTypeTarget::BorrowError => InferTy::BorrowError,
                BuiltinTypeTarget::BorrowMutError => InferTy::BorrowMutError,
                BuiltinTypeTarget::BTreeSet => InferTy::BTreeSet(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::HashSet => InferTy::HashSet(Box::new(
                    args.into_iter().next().unwrap_or(InferTy::Error),
                )),
                BuiltinTypeTarget::BTreeMap => {
                    let mut it = args.into_iter();
                    InferTy::BTreeMap {
                        key: Box::new(it.next().unwrap_or(InferTy::Error)),
                        val: Box::new(it.next().unwrap_or(InferTy::Error)),
                    }
                }
                BuiltinTypeTarget::HashMap => {
                    let mut it = args.into_iter();
                    InferTy::HashMap {
                        key: Box::new(it.next().unwrap_or(InferTy::Error)),
                        val: Box::new(it.next().unwrap_or(InferTy::Error)),
                    }
                }
                BuiltinTypeTarget::TineResultAlias => {
                    if args.len() == 1 {
                        InferTy::Result {
                            ok: Box::new(args[0].clone()),
                            err: Box::new(InferTy::TineError),
                        }
                    } else {
                        diags.push(Diagnostic::new(
                            "T0101",
                            format!("`tine_std::Result` expects 1 generic argument, found {}", args.len()),
                            span,
                        ));
                        InferTy::Error
                    }
                }
                BuiltinTypeTarget::Result => {
                    if args.len() == 2 {
                        InferTy::Result {
                            ok: Box::new(args[0].clone()),
                            err: Box::new(args[1].clone()),
                        }
                    } else {
                        diags.push(Diagnostic::new(
                            "T0101",
                            format!("`Result` expects 2 generic arguments, found {}", args.len()),
                            span,
                        ));
                        InferTy::Error
                    }
                }
            },
        }
    }

    pub fn resolve_ty(
        &self,
        mod_id: ModuleId,
        ty: &Ty,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        diags: &mut Vec<Diagnostic>,
    ) -> InferTy {
        self.resolve_ty_with_assoc(mod_id, ty, generic_params, self_ty, None, diags)
    }

    pub fn resolve_ty_with_assoc(
        &self,
        mod_id: ModuleId,
        ty: &Ty,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        assoc_types: Option<&BTreeMap<String, InferTy>>,
        diags: &mut Vec<Diagnostic>,
    ) -> InferTy {
        match ty {
            Ty::Path(p) => self.resolve_type_path_with_assoc(
                mod_id,
                p,
                generic_params,
                self_ty,
                assoc_types,
                diags,
            ),
            Ty::Ref { is_mut, inner, .. } => InferTy::Ref {
                is_mut: *is_mut,
                inner: Box::new(self.resolve_ty_with_assoc(
                    mod_id,
                    inner,
                    generic_params,
                    self_ty,
                    assoc_types,
                    diags,
                )),
            },
            Ty::Tuple { elems, .. } => {
                if elems.is_empty() {
                    InferTy::Unit
                } else {
                    InferTy::Tuple(
                        elems
                            .iter()
                            .map(|e| {
                                self.resolve_ty_with_assoc(
                                    mod_id,
                                    e,
                                    generic_params,
                                    self_ty,
                                    assoc_types,
                                    diags,
                                )
                            })
                            .collect(),
                    )
                }
            }
            Ty::Slice { inner, .. } => InferTy::Slice(Box::new(self.resolve_ty_with_assoc(
                mod_id,
                inner,
                generic_params,
                self_ty,
                assoc_types,
                diags,
            ))),
            Ty::Array { inner, len, span } => {
                let elem = self.resolve_ty_with_assoc(
                    mod_id,
                    inner,
                    generic_params,
                    self_ty,
                    assoc_types,
                    diags,
                );
                let count = len
                    .as_ref()
                    .and_then(|e| eval_const_usize(e))
                    .unwrap_or_else(|| {
                        diags.push(Diagnostic::new(
                            "T0101",
                            "array length must be a constant integer literal",
                            *span,
                        ));
                        0
                    });
                InferTy::Array {
                    elem: Box::new(elem),
                    len: count,
                }
            }
            Ty::DynTrait { bounds, span } => {
                let trait_paths: Vec<&Path> = bounds
                    .iter()
                    .filter_map(|b| match b {
                        TypeBound::Trait { path, .. } => Some(path),
                        _ => None,
                    })
                    .collect();
                let Some(path) = trait_paths.first().copied() else {
                    return InferTy::Error;
                };
                if trait_paths.len() > 1 {
                    diags.push(Diagnostic::new(
                        "T0109",
                        "trait objects with multiple trait bounds are not supported",
                        *span,
                    ));
                    return InferTy::Error;
                }
                match self.resolve_trait_path(mod_id, path, diags) {
                    Some(ResolvedTraitTarget::Builtin(BuiltinTrait::Error)) => InferTy::DynError,
                    Some(ResolvedTraitTarget::FnTrait(kind)) => {
                        let Some(PathArgs::Parenthesized { inputs, output, .. }) =
                            path.segments.last().and_then(|s| s.args.as_ref())
                        else {
                            diags.push(Diagnostic::new(
                                "T0109",
                                format!(
                                    "expected parenthesized signature on `{}` trait object (e.g. `dyn {}(i64) -> i64`)",
                                    kind.trait_name(),
                                    kind.trait_name()
                                ),
                                *span,
                            ));
                            return InferTy::Error;
                        };
                        let params = inputs
                            .iter()
                            .map(|inp| {
                                self.resolve_ty_with_assoc(
                                    mod_id,
                                    inp,
                                    generic_params,
                                    self_ty,
                                    assoc_types,
                                    diags,
                                )
                            })
                            .collect();
                        let ret = output
                            .as_ref()
                            .map(|r| {
                                self.resolve_ty_with_assoc(
                                    mod_id,
                                    r,
                                    generic_params,
                                    self_ty,
                                    assoc_types,
                                    diags,
                                )
                            })
                            .unwrap_or(InferTy::Unit);
                        InferTy::DynFn {
                            kind,
                            params,
                            ret: Box::new(ret),
                        }
                    }
                    Some(ResolvedTraitTarget::User(tid)) => {
                        if !self.traits[tid.0].is_object_safe {
                            diags.push(
                                Diagnostic::new(
                                    "T0109",
                                    format!(
                                        "trait `{}` cannot be made into a trait object (`dyn {}`)",
                                        self.traits[tid.0].name, self.traits[tid.0].name
                                    ),
                                    *span,
                                )
                                .with_help("ensure all trait methods take `&self` or `&mut self`, have no generic parameters, and do not mention `Self` in arguments/return"),
                            );
                            return InferTy::Error;
                        }
                        let last_seg = path.segments.last().unwrap();
                        let args = self.resolve_segment_type_args_with_assoc(
                            mod_id,
                            last_seg,
                            generic_params,
                            self_ty,
                            assoc_types,
                            diags,
                        );
                        InferTy::DynTrait { id: tid, args }
                    }
                    _ => {
                        diags.push(Diagnostic::new(
                            "T0109",
                            format!(
                                "only object-safe traits, `Fn`/`FnMut`/`FnOnce`, or `std::error::Error` can be used in `dyn {}`",
                                path.joined_names()
                            ),
                            *span,
                        ));
                        InferTy::Error
                    }
                }
            }
            Ty::FnPtr { params, ret, .. } => InferTy::FnPtr {
                params: params
                    .iter()
                    .map(|p| {
                        self.resolve_ty_with_assoc(
                            mod_id,
                            p,
                            generic_params,
                            self_ty,
                            assoc_types,
                            diags,
                        )
                    })
                    .collect(),
                ret: Box::new(
                    ret.as_ref()
                        .map(|r| {
                            self.resolve_ty_with_assoc(
                                mod_id,
                                r,
                                generic_params,
                                self_ty,
                                assoc_types,
                                diags,
                            )
                        })
                        .unwrap_or(InferTy::Unit),
                ),
            },
            Ty::Paren { inner, .. } => {
                self.resolve_ty_with_assoc(mod_id, inner, generic_params, self_ty, assoc_types, diags)
            }
            Ty::Unit(_) => InferTy::Unit,
            Ty::Never(_) => InferTy::Never,
            Ty::Infer(_) | Ty::Error(_) => InferTy::Error,
            Ty::ImplTrait { bounds, .. } => {
                for b in bounds {
                    if let TypeBound::Trait { path, .. } = b
                        && let Some(seg) = path.segments.last()
                        && let Some(PathArgs::AngleBracketed { args, .. }) = &seg.args
                    {
                        for a in args {
                            if let GenericArg::AssocType {
                                name,
                                ty: Some(item_ty),
                                ..
                            } = a
                                && name == "Item"
                            {
                                let item = self.resolve_ty_with_assoc(
                                    mod_id,
                                    item_ty,
                                    generic_params,
                                    self_ty,
                                    assoc_types,
                                    diags,
                                );
                                return InferTy::ImplIter {
                                    id: 0,
                                    item: Box::new(item),
                                    double_ended: false,
                                };
                            }
                        }
                    }
                }
                InferTy::Error
            }
            _ => InferTy::Error,
        }
    }

    pub fn resolve_trait_path(
        &self,
        mod_id: ModuleId,
        path: &Path,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<ResolvedTraitTarget> {
        let segs: Vec<&str> = path.segments.iter().map(|s| s.ident.as_str()).collect();
        if segs.is_empty() {
            return None;
        }
        let leaf = segs[segs.len() - 1];
        if segs.len() == 1 && !path.leading_colon {
            if let Some(&(tid, _)) = self.modules[mod_id.0].traits.get(leaf) {
                return Some(ResolvedTraitTarget::User(tid));
            }
            if let Some((imp, _)) = self.modules[mod_id.0].imported_traits.get(leaf) {
                return Some(imp.clone());
            }
            match leaf {
                "Fn" => return Some(ResolvedTraitTarget::FnTrait(crate::hir::ClosureKind::Fn)),
                "FnMut" => return Some(ResolvedTraitTarget::FnTrait(crate::hir::ClosureKind::FnMut)),
                "FnOnce" => return Some(ResolvedTraitTarget::FnTrait(crate::hir::ClosureKind::FnOnce)),
                _ => {}
            }
            if let Some(bt) = BuiltinTrait::from_name(leaf)
                && matches!(
                    bt,
                    BuiltinTrait::Copy
                        | BuiltinTrait::Clone
                        | BuiltinTrait::PartialEq
                        | BuiltinTrait::Eq
                        | BuiltinTrait::PartialOrd
                        | BuiltinTrait::Ord
                        | BuiltinTrait::Hash
                        | BuiltinTrait::Default
                        | BuiltinTrait::TineJson
                        | BuiltinTrait::FromStr
                        | BuiltinTrait::ToString
                        | BuiltinTrait::From
                        | BuiltinTrait::Into
                        | BuiltinTrait::Iterator
                        | BuiltinTrait::IntoIterator
                        | BuiltinTrait::FromIterator
                        | BuiltinTrait::DoubleEndedIterator
                        | BuiltinTrait::ExactSizeIterator
                        | BuiltinTrait::Future
                        | BuiltinTrait::IntoFuture
                )
            {
                return Some(ResolvedTraitTarget::Builtin(bt));
            }
            return None;
        }
        let parent_segs = &segs[..segs.len() - 1];
        match self.resolve_module_path(mod_id, parent_segs, path.span, false, diags) {
            Some(ResolvedModTarget::UserMod(m)) => {
                let can_see_priv = self.is_visible(mod_id, m, false);
                if let Some(&(tid, is_pub)) = self.modules[m.0].traits.get(leaf) {
                    if !is_pub && !can_see_priv {
                        diags.push(Diagnostic::new(
                            "T0104",
                            format!("trait `{leaf}` is private"),
                            path.span,
                        ));
                    }
                    return Some(ResolvedTraitTarget::User(tid));
                }
                if let Some((imp, is_pub)) = self.modules[m.0].imported_traits.get(leaf) {
                    if !*is_pub && !can_see_priv {
                        diags.push(Diagnostic::new(
                            "T0104",
                            format!("trait `{leaf}` is private"),
                            path.span,
                        ));
                    }
                    return Some(imp.clone());
                }
                None
            }
            Some(ResolvedModTarget::StdMod(prefix)) => {
                match (prefix.as_str(), leaf) {
                    ("std::fmt", "Display" | "Debug" | "Write") => {
                        BuiltinTrait::from_name(leaf).map(ResolvedTraitTarget::Builtin)
                    }
                    ("std::error", "Error") => {
                        Some(ResolvedTraitTarget::Builtin(BuiltinTrait::Error))
                    }
                    ("std::future", "Future" | "IntoFuture") => {
                        BuiltinTrait::from_name(leaf).map(ResolvedTraitTarget::Builtin)
                    }
                    ("std::iter", "Iterator" | "IntoIterator" | "FromIterator" | "DoubleEndedIterator" | "ExactSizeIterator") => {
                        BuiltinTrait::from_name(leaf).map(ResolvedTraitTarget::Builtin)
                    }
                    ("std::ops", "Fn") => {
                        Some(ResolvedTraitTarget::FnTrait(crate::hir::ClosureKind::Fn))
                    }
                    ("std::ops", "FnMut") => {
                        Some(ResolvedTraitTarget::FnTrait(crate::hir::ClosureKind::FnMut))
                    }
                    ("std::ops", "FnOnce") => {
                        Some(ResolvedTraitTarget::FnTrait(crate::hir::ClosureKind::FnOnce))
                    }
                    ("std::ops", _)
                        if matches!(
                            leaf,
                            "Add"
                                | "Sub"
                                | "Mul"
                                | "Div"
                                | "Rem"
                                | "Neg"
                                | "Not"
                                | "BitAnd"
                                | "BitOr"
                                | "BitXor"
                                | "Shl"
                                | "Shr"
                                | "AddAssign"
                                | "SubAssign"
                                | "MulAssign"
                                | "DivAssign"
                                | "RemAssign"
                                | "BitAndAssign"
                                | "BitOrAssign"
                                | "BitXorAssign"
                                | "ShlAssign"
                                | "ShrAssign"
                                | "Index"
                                | "IndexMut"
                                | "Deref"
                                | "DerefMut"
                        ) =>
                    {
                        BuiltinTrait::from_name(leaf).map(ResolvedTraitTarget::Builtin)
                    }
                    ("std::cmp", "PartialEq" | "Eq" | "PartialOrd" | "Ord")
                    | ("std::clone", "Clone")
                    | ("std::marker", "Copy")
                    | ("std::default", "Default")
                    | ("std::hash", "Hash")
                    | ("std::convert", "From" | "Into")
                    | ("std::str", "FromStr")
                    | ("std::string", "ToString")
                    | ("tine_std::json", "TineJson") => {
                        BuiltinTrait::from_name(leaf).map(ResolvedTraitTarget::Builtin)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn resolve_generic_params(
        &self,
        mod_id: ModuleId,
        params: &[GenericParam],
        extra_bounds: &[WherePred],
        self_ty: Option<&InferTy>,
        diags: &mut Vec<Diagnostic>,
    ) -> Vec<RawGenericParam> {
        let mut out = Vec::new();
        for p in params {
            if let GenericParam::Type(tp) = p {
                let idx = out.len();
                out.push(RawGenericParam {
                    name: tp.name.clone(),
                    index: idx,
                    bounds: Vec::new(),
                });
            }
        }
        for p in params {
            if let GenericParam::Type(tp) = p
                && let Some(pos) = out.iter().position(|g| g.name == tp.name)
            {
                let mut bounds = Vec::new();
                for b in &tp.bounds {
                    if let Some(rb) = self.resolve_bound(mod_id, b, &out, self_ty, diags) {
                        bounds.push(rb);
                    }
                }
                out[pos].bounds = bounds;
            }
        }
        for pred in extra_bounds {
            if let WherePredKind::Type { ty, bounds } = &pred.kind
                && let Ty::Path(p) = ty.peel_parens()
                && let Some(name) = p.as_ident()
                && let Some(pos) = out.iter().position(|g| g.name == name)
            {
                for b in bounds {
                    if let Some(rb) = self.resolve_bound(mod_id, b, &out, self_ty, diags) {
                        out[pos].bounds.push(rb);
                    }
                }
            }
        }
        out
    }

    fn resolve_bound(
        &self,
        mod_id: ModuleId,
        bound: &TypeBound,
        generic_params: &[RawGenericParam],
        self_ty: Option<&InferTy>,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<ResolvedTraitBound> {
        let TypeBound::Trait { path, .. } = bound else {
            return None;
        };
        let Some(target) = self.resolve_trait_path(mod_id, path, diags) else {
            diags.push(Diagnostic::new(
                "T0101",
                format!("cannot find trait `{}` in this scope", path.joined_names()),
                path.span,
            ));
            return None;
        };
        let mut type_args = Vec::new();
        let mut assoc_item = None;
        if let Some(last) = path.segments.last()
            && let Some(args) = &last.args
        {
            match args {
                PathArgs::AngleBracketed { args, .. } => {
                    for a in args {
                        match a {
                            GenericArg::Type(t) => {
                                type_args.push(self.resolve_ty(mod_id, t, generic_params, self_ty, diags));
                            }
                            GenericArg::AssocType { name, ty: Some(t), .. } if name == "Item" => {
                                assoc_item = Some(self.resolve_ty(mod_id, t, generic_params, self_ty, diags));
                            }
                            _ => {}
                        }
                    }
                }
                PathArgs::Parenthesized { inputs, output, .. } => {
                    let in_tys: Vec<InferTy> = inputs
                        .iter()
                        .map(|t| self.resolve_ty(mod_id, t, generic_params, self_ty, diags))
                        .collect();
                    let ret_ty = output
                        .as_ref()
                        .map(|r| self.resolve_ty(mod_id, r, generic_params, self_ty, diags))
                        .unwrap_or(InferTy::Unit);
                    type_args.push(InferTy::Tuple(in_tys));
                    type_args.push(ret_ty);
                }
            }
        }
        Some(ResolvedTraitBound {
            trait_target: target,
            type_args,
            assoc_item,
        })
    }

    fn resolve_struct_sig(
        &mut self,
        mod_id: ModuleId,
        sid: RawStructId,
        s: &StructDef,
        diags: &mut Vec<Diagnostic>,
    ) {
        let gp = self.resolve_generic_params(mod_id, &s.generic_params, &s.where_clause, None, diags);
        let self_ty = InferTy::Struct {
            id: sid,
            args: gp
                .iter()
                .map(|g| InferTy::GenericParam {
                    index: g.index,
                    name: g.name.clone(),
                })
                .collect(),
        };
        let kind = match &s.kind {
            StructKind::Named(fields) => RawStructKind::Named(
                fields
                    .iter()
                    .map(|f| RawFieldDef {
                        name: f.name.clone(),
                        ty: self.resolve_ty(mod_id, &f.ty, &gp, Some(&self_ty), diags),
                        is_pub: f.visibility.is_pub(),
                        span: f.span,
                    })
                    .collect(),
            ),
            StructKind::Tuple(fields) => RawStructKind::Tuple(
                fields
                    .iter()
                    .map(|f| self.resolve_ty(mod_id, &f.ty, &gp, Some(&self_ty), diags))
                    .collect(),
            ),
            StructKind::Unit => RawStructKind::Unit,
        };
        self.structs[sid.0].generic_params = gp;
        self.structs[sid.0].kind = kind;
    }

    fn resolve_enum_sig(
        &mut self,
        mod_id: ModuleId,
        eid: RawEnumId,
        e: &EnumDef,
        diags: &mut Vec<Diagnostic>,
    ) {
        let gp = self.resolve_generic_params(mod_id, &e.generic_params, &e.where_clause, None, diags);
        let self_ty = InferTy::Enum {
            id: eid,
            args: gp
                .iter()
                .map(|g| InferTy::GenericParam {
                    index: g.index,
                    name: g.name.clone(),
                })
                .collect(),
        };
        let mut next_disc = 0i64;
        let mut variants = Vec::with_capacity(e.variants.len());
        for v in &e.variants {
            let kind = match &v.kind {
                StructKind::Named(fields) => RawStructKind::Named(
                    fields
                        .iter()
                        .map(|f| RawFieldDef {
                            name: f.name.clone(),
                            ty: self.resolve_ty(mod_id, &f.ty, &gp, Some(&self_ty), diags),
                            is_pub: f.visibility.is_pub(),
                            span: f.span,
                        })
                        .collect(),
                ),
                StructKind::Tuple(fields) => RawStructKind::Tuple(
                    fields
                        .iter()
                        .map(|f| self.resolve_ty(mod_id, &f.ty, &gp, Some(&self_ty), diags))
                        .collect(),
                ),
                StructKind::Unit => RawStructKind::Unit,
            };
            let disc = if matches!(kind, RawStructKind::Unit) {
                if let Some(dexpr) = &v.discriminant
                    && let Some(val) = eval_const_i64(dexpr)
                {
                    next_disc = val + 1;
                    Some(val)
                } else {
                    let val = next_disc;
                    next_disc += 1;
                    Some(val)
                }
            } else {
                None
            };
            variants.push(RawVariantDef {
                name: v.name.clone(),
                kind,
                discriminant: disc,
                span: v.span,
            });
        }
        self.enums[eid.0].generic_params = gp;
        self.enums[eid.0].variants = variants;
    }

    fn resolve_trait_sig(
        &mut self,
        mod_id: ModuleId,
        tid: RawTraitId,
        tr: &TraitDef,
        diags: &mut Vec<Diagnostic>,
    ) {
        let gp = self.resolve_generic_params(mod_id, &tr.generic_params, &tr.where_clause, None, diags);
        let mut supertraits = Vec::new();
        for st in &tr.supertraits {
            if let Some(rb) = self.resolve_bound(mod_id, st, &gp, Some(&InferTy::SelfTy), diags) {
                supertraits.push(rb);
            }
        }
        let mut methods = Vec::new();
        let mut is_object_safe = true;
        for st in &supertraits {
            if matches!(
                st.trait_target,
                ResolvedTraitTarget::Builtin(
                    BuiltinTrait::Clone
                        | BuiltinTrait::PartialEq
                        | BuiltinTrait::Eq
                        | BuiltinTrait::PartialOrd
                        | BuiltinTrait::Ord
                        | BuiltinTrait::Hash
                        | BuiltinTrait::Default
                )
            ) {
                is_object_safe = false;
            }
        }

        for it in &tr.items {
            if let Item::Fn(f) = it {
                let mut mgp = gp.clone();
                let mut method_only_gp = self.resolve_generic_params(
                    mod_id,
                    &f.generic_params,
                    &f.where_clause,
                    Some(&InferTy::SelfTy),
                    diags,
                );
                for g in &mut method_only_gp {
                    g.index += gp.len();
                }
                mgp.extend(method_only_gp.clone());

                let receiver = match f.receiver() {
                    Some(r) if r.is_ref && r.is_mut => ReceiverKind::RefMut,
                    Some(r) if r.is_ref => ReceiverKind::Ref,
                    Some(_) => ReceiverKind::Value,
                    None => ReceiverKind::None,
                };
                if !method_only_gp.is_empty()
                    || matches!(receiver, ReceiverKind::None | ReceiverKind::Value)
                {
                    is_object_safe = false;
                }

                let mut params = Vec::new();
                for p in &f.params {
                    if let FnParam::Typed(tp) = p {
                        let pty = self.resolve_ty(mod_id, &tp.ty, &mgp, Some(&InferTy::SelfTy), diags);
                        if infer_ty_mentions_self(&pty) {
                            is_object_safe = false;
                        }
                        params.push((pat_simple_name(&tp.pat), pty));
                    }
                }
                let ret_ty = f
                    .ret_ty
                    .as_ref()
                    .map(|rt| self.resolve_ty(mod_id, rt, &mgp, Some(&InferTy::SelfTy), diags))
                    .unwrap_or(InferTy::Unit);
                if infer_ty_mentions_self(&ret_ty) {
                    is_object_safe = false;
                }

                let default_fn = if f.body.is_some() {
                    let fid = RawFnId(self.fns.len());
                    self.fns.push(RawFnDef {
                        id: fid,
                        module_id: mod_id,
                        name: f.name.clone(),
                        qual_name: format!("{}::{}", tr.name, f.name),
                        is_pub: true,
                        is_async: f.is_async,
                        generic_params: Vec::new(),
                        receiver: ReceiverKind::None,
                        params: Vec::new(),
                        ret_ty: InferTy::Unit,
                        impl_iter_ret: None,
                        body: f.body.clone(),
                        owner_self_ty: Some(InferTy::SelfTy),
                        impl_trait: Some(ResolvedTraitTarget::User(tid)),
                        assoc_types: BTreeMap::new(),
                        span: f.span,
                    });
                    self.resolve_fn_sig(
                        mod_id,
                        fid,
                        f,
                        Some(&InferTy::SelfTy),
                        &gp,
                        Some(ResolvedTraitTarget::User(tid)),
                        None,
                        diags,
                    );
                    Some(fid)
                } else {
                    None
                };

                methods.push(RawTraitMethod {
                    name: f.name.clone(),
                    receiver,
                    generic_params: mgp,
                    params,
                    ret_ty,
                    default_fn,
                    span: f.span,
                });
            }
        }
        self.traits[tid.0].generic_params = gp;
        self.traits[tid.0].supertraits = supertraits;
        self.traits[tid.0].methods = methods;
        self.traits[tid.0].is_object_safe = is_object_safe;
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_fn_sig(
        &mut self,
        mod_id: ModuleId,
        fid: RawFnId,
        f: &FnDef,
        owner_self_ty: Option<&InferTy>,
        parent_gp: &[RawGenericParam],
        impl_trait: Option<ResolvedTraitTarget>,
        assoc_types: Option<&BTreeMap<String, InferTy>>,
        diags: &mut Vec<Diagnostic>,
    ) {
        let mut gp = parent_gp.to_vec();
        let mut own_gp = self.resolve_generic_params(
            mod_id,
            &f.generic_params,
            &f.where_clause,
            owner_self_ty,
            diags,
        );
        for g in &mut own_gp {
            g.index += parent_gp.len();
        }
        gp.extend(own_gp);

        // Desugar `impl Trait` in fn parameter position into synthetic generic params
        let mut impl_param_counter = 0usize;
        let mut receiver = ReceiverKind::None;
        let mut params = Vec::new();

        for p in &f.params {
            match p {
                FnParam::Receiver(r) => {
                    receiver = if r.is_ref && r.is_mut {
                        ReceiverKind::RefMut
                    } else if r.is_ref {
                        ReceiverKind::Ref
                    } else {
                        ReceiverKind::Value
                    };
                    let self_base = owner_self_ty.cloned().unwrap_or(InferTy::SelfTy);
                    let rty = if r.is_ref {
                        InferTy::Ref {
                            is_mut: r.is_mut,
                            inner: Box::new(self_base),
                        }
                    } else {
                        self_base
                    };
                    params.push(RawFnParam {
                        pat: Pat::Ident {
                            is_mut: r.is_mut && !r.is_ref,
                            is_ref: false,
                            name: "self".to_string(),
                            subpat: None,
                            span: r.span,
                        },
                        name: "self".to_string(),
                        ty: rty,
                        is_mut: r.is_mut && !r.is_ref,
                        span: r.span,
                    });
                }
                FnParam::Typed(tp) => {
                    let pty = if let Ty::ImplTrait { bounds, .. } = tp.ty.peel_parens() {
                        let idx = gp.len();
                        let gname = format!("__Impl{impl_param_counter}");
                        impl_param_counter += 1;
                        let mut rbounds = Vec::new();
                        for b in bounds {
                            if let Some(rb) = self.resolve_bound(mod_id, b, &gp, owner_self_ty, diags) {
                                rbounds.push(rb);
                            }
                        }
                        gp.push(RawGenericParam {
                            name: gname.clone(),
                            index: idx,
                            bounds: rbounds,
                        });
                        InferTy::GenericParam {
                            index: idx,
                            name: gname,
                        }
                    } else {
                        self.resolve_ty_with_assoc(mod_id, &tp.ty, &gp, owner_self_ty, assoc_types, diags)
                    };
                    params.push(RawFnParam {
                        pat: tp.pat.clone(),
                        name: pat_simple_name(&tp.pat),
                        ty: pty,
                        is_mut: matches!(&tp.pat, Pat::Ident { is_mut: true, .. }),
                        span: tp.span,
                    });
                }
            }
        }

        let mut impl_iter_ret = None;
        let ret_ty = match &f.ret_ty {
            Some(rt) => {
                let resolved =
                    self.resolve_ty_with_assoc(mod_id, rt, &gp, owner_self_ty, assoc_types, diags);
                if let InferTy::ImplIter { item, .. } = resolved {
                    let id = self.next_impl_iter_id;
                    self.next_impl_iter_id += 1;
                    impl_iter_ret = Some((id, (*item).clone()));
                    InferTy::ImplIter {
                        id,
                        item,
                        double_ended: false,
                    }
                } else {
                    resolved
                }
            }
            None => InferTy::Unit,
        };

        let def = &mut self.fns[fid.0];
        def.generic_params = gp;
        def.receiver = receiver;
        def.params = params;
        def.ret_ty = ret_ty;
        def.impl_iter_ret = impl_iter_ret;
        def.owner_self_ty = owner_self_ty.cloned();
        def.impl_trait = impl_trait;
        def.assoc_types = assoc_types.cloned().unwrap_or_default();
    }

    fn resolve_impl_block(&mut self, mod_id: ModuleId, imp: &ImplBlock, diags: &mut Vec<Diagnostic>) {
        let gp = self.resolve_generic_params(mod_id, &imp.generic_params, &imp.where_clause, None, diags);
        let self_ty = self.resolve_ty(mod_id, &imp.self_ty, &gp, None, diags);

        if let Some(trait_path) = &imp.trait_path {
            let Some(trait_target) = self.resolve_trait_path(mod_id, trait_path, diags) else {
                diags.push(Diagnostic::new(
                    "T0101",
                    format!("cannot find trait `{}` in this scope", trait_path.joined_names()),
                    trait_path.span,
                ));
                return;
            };
            let last_seg = trait_path.segments.last().unwrap();
            let trait_args = self.resolve_segment_type_args(mod_id, last_seg, &gp, Some(&self_ty), diags);
            let mut assoc_types = BTreeMap::new();
            let inherit_supertrait = match &trait_target {
                ResolvedTraitTarget::Builtin(
                    BuiltinTrait::DoubleEndedIterator | BuiltinTrait::ExactSizeIterator,
                ) => Some(ResolvedTraitTarget::Builtin(BuiltinTrait::Iterator)),
                ResolvedTraitTarget::Builtin(BuiltinTrait::IndexMut) => {
                    Some(ResolvedTraitTarget::Builtin(BuiltinTrait::Index))
                }
                ResolvedTraitTarget::Builtin(BuiltinTrait::DerefMut) => {
                    Some(ResolvedTraitTarget::Builtin(BuiltinTrait::Deref))
                }
                _ => None,
            };
            if let Some(super_target) = inherit_supertrait {
                for existing in &self.trait_impls {
                    if existing.self_ty == self_ty
                        && existing.trait_target == super_target
                        && (super_target != ResolvedTraitTarget::Builtin(BuiltinTrait::Index)
                            || existing.trait_args == trait_args)
                    {
                        for (k, v) in &existing.assoc_types {
                            assoc_types.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
            }
            for it in &imp.items {
                if let Item::TypeAlias(ta) = it
                    && let Some(ref ty) = ta.ty
                {
                    let rty = self.resolve_ty(mod_id, ty, &gp, Some(&self_ty), diags);
                    assoc_types.insert(ta.name.clone(), rty);
                }
            }
            let mut methods = BTreeMap::new();
            for it in &imp.items {
                if let Item::Fn(f) = it {
                    let fid = RawFnId(self.fns.len());
                    let owner_name = type_short_name(&self_ty, &self.structs, &self.enums);
                    self.fns.push(RawFnDef {
                        id: fid,
                        module_id: mod_id,
                        name: f.name.clone(),
                        qual_name: format!("{owner_name}::{}", f.name),
                        is_pub: true,
                        is_async: f.is_async,
                        generic_params: Vec::new(),
                        receiver: ReceiverKind::None,
                        params: Vec::new(),
                        ret_ty: InferTy::Unit,
                        impl_iter_ret: None,
                        body: f.body.clone(),
                        owner_self_ty: Some(self_ty.clone()),
                        impl_trait: Some(trait_target.clone()),
                        assoc_types: assoc_types.clone(),
                        span: f.span,
                    });
                    self.resolve_fn_sig(
                        mod_id,
                        fid,
                        f,
                        Some(&self_ty),
                        &gp,
                        Some(trait_target.clone()),
                        Some(&assoc_types),
                        diags,
                    );
                    methods.insert(f.name.clone(), fid);
                }
            }
            if let ResolvedTraitTarget::Builtin(bt) = &trait_target {
                let (req_assoc, req_method): (&[&str], Option<&str>) = match bt {
                    BuiltinTrait::Iterator => (&["Item"], Some("next")),
                    BuiltinTrait::IntoIterator => (&["Item", "IntoIter"], Some("into_iter")),
                    BuiltinTrait::FromIterator => (&[], Some("from_iter")),
                    BuiltinTrait::DoubleEndedIterator => (&[], Some("next_back")),
                    BuiltinTrait::ExactSizeIterator => (&[], Some("len")),
                    BuiltinTrait::Display => (&[], Some("fmt")),
                    BuiltinTrait::Debug => (&[], Some("fmt")),
                    BuiltinTrait::Add => (&["Output"], Some("add")),
                    BuiltinTrait::Sub => (&["Output"], Some("sub")),
                    BuiltinTrait::Mul => (&["Output"], Some("mul")),
                    BuiltinTrait::Div => (&["Output"], Some("div")),
                    BuiltinTrait::Rem => (&["Output"], Some("rem")),
                    BuiltinTrait::Neg => (&["Output"], Some("neg")),
                    BuiltinTrait::Not => (&["Output"], Some("not")),
                    BuiltinTrait::BitAnd => (&["Output"], Some("bitand")),
                    BuiltinTrait::BitOr => (&["Output"], Some("bitor")),
                    BuiltinTrait::BitXor => (&["Output"], Some("bitxor")),
                    BuiltinTrait::Shl => (&["Output"], Some("shl")),
                    BuiltinTrait::Shr => (&["Output"], Some("shr")),
                    BuiltinTrait::AddAssign => (&[], Some("add_assign")),
                    BuiltinTrait::SubAssign => (&[], Some("sub_assign")),
                    BuiltinTrait::MulAssign => (&[], Some("mul_assign")),
                    BuiltinTrait::DivAssign => (&[], Some("div_assign")),
                    BuiltinTrait::RemAssign => (&[], Some("rem_assign")),
                    BuiltinTrait::BitAndAssign => (&[], Some("bitand_assign")),
                    BuiltinTrait::BitOrAssign => (&[], Some("bitor_assign")),
                    BuiltinTrait::BitXorAssign => (&[], Some("bitxor_assign")),
                    BuiltinTrait::ShlAssign => (&[], Some("shl_assign")),
                    BuiltinTrait::ShrAssign => (&[], Some("shr_assign")),
                    BuiltinTrait::Index => (&["Output"], Some("index")),
                    BuiltinTrait::IndexMut => (&[], Some("index_mut")),
                    BuiltinTrait::Deref => (&["Target"], Some("deref")),
                    BuiltinTrait::DerefMut => (&[], Some("deref_mut")),
                    BuiltinTrait::From => (&[], Some("from")),
                    BuiltinTrait::Into => (&[], Some("into")),
                    _ => (&[], None),
                };
                for a in req_assoc {
                    if !assoc_types.contains_key(*a) {
                        diags.push(Diagnostic::new(
                            "T0107",
                            format!("not all trait items implemented, missing: `{a}` in `impl {}`", bt.name()),
                            imp.span,
                        ));
                    }
                }
                if let Some(m) = req_method
                    && !methods.contains_key(m)
                {
                    diags.push(Diagnostic::new(
                        "T0107",
                        format!("not all trait items implemented, missing: `{m}` in `impl {}`", bt.name()),
                        imp.span,
                    ));
                }
            }
            if let ResolvedTraitTarget::User(tid) = trait_target {
                let trait_def = self.traits[tid.0].clone();
                for req in &trait_def.methods {
                    if !methods.contains_key(&req.name) {
                        if let Some(def_fid) = req.default_fn {
                            // Clone default trait method instantiated for `self_ty`
                            let fid = RawFnId(self.fns.len());
                            let mut cloned = self.fns[def_fid.0].clone();
                            cloned.id = fid;
                            cloned.qual_name = format!(
                                "{}::{}",
                                type_short_name(&self_ty, &self.structs, &self.enums),
                                req.name
                            );
                            cloned.owner_self_ty = Some(self_ty.clone());
                            let trait_gp_len = trait_def.generic_params.len();
                            let orig_gp = std::mem::take(&mut cloned.generic_params);
                            let mut new_gp = gp.clone();
                            let mut sub_args = Vec::with_capacity(orig_gp.len());
                            for i in 0..trait_gp_len {
                                sub_args.push(trait_args.get(i).cloned().unwrap_or(InferTy::Error));
                            }
                            for mut mg in orig_gp.into_iter().skip(trait_gp_len) {
                                let new_idx = new_gp.len();
                                sub_args.push(InferTy::GenericParam {
                                    index: new_idx,
                                    name: mg.name.clone(),
                                });
                                mg.index = new_idx;
                                new_gp.push(mg);
                            }
                            cloned.generic_params = new_gp;
                            for p in &mut cloned.params {
                                p.ty = substitute_infer_ty(&p.ty, &sub_args, Some(&self_ty));
                            }
                            cloned.ret_ty =
                                substitute_infer_ty(&cloned.ret_ty, &sub_args, Some(&self_ty));
                            self.fns.push(cloned);
                            methods.insert(req.name.clone(), fid);
                        } else {
                            diags.push(Diagnostic::new(
                                "T0107",
                                format!(
                                    "not all trait items implemented, missing: `{}` in `impl {}`",
                                    req.name, trait_def.name
                                ),
                                imp.span,
                            ));
                        }
                    } else if let Some(&impl_fid) = methods.get(&req.name) {
                        let impl_fn = &self.fns[impl_fid.0];
                        if impl_fn.receiver != req.receiver || impl_fn.params.len() != req.params.len() + usize::from(req.receiver != ReceiverKind::None) {
                            diags.push(Diagnostic::new(
                                "T0107",
                                format!(
                                    "method `{}` has an incompatible signature for trait `{}`",
                                    req.name, trait_def.name
                                ),
                                impl_fn.span,
                            ));
                        }
                    }
                }
            }
            self.trait_impls.push(RawTraitImpl {
                module_id: mod_id,
                trait_target,
                trait_args,
                self_ty,
                generic_params: gp,
                assoc_types,
                methods,
                span: imp.span,
            });
        } else {
            let (owner_key, owner_mod) = match &self_ty {
                InferTy::Struct { id, .. } => {
                    (Some(MethodOwnerKey::Struct(*id)), Some(self.structs[id.0].module_id))
                }
                InferTy::Enum { id, .. } => {
                    (Some(MethodOwnerKey::Enum(*id)), Some(self.enums[id.0].module_id))
                }
                _ => {
                    diags.push(Diagnostic::new(
                        "T0101",
                        "inherent `impl` blocks are only allowed on structs and enums defined in this crate",
                        imp.self_ty.span(),
                    ));
                    (None, None)
                }
            };
            let (Some(key), Some(def_mod)) = (owner_key, owner_mod) else {
                return;
            };
            if self.modules[mod_id.0].crate_root != self.modules[def_mod.0].crate_root {
                diags.push(Diagnostic::new(
                    "T0101",
                    "cannot define inherent `impl` for a type defined outside the current crate",
                    imp.self_ty.span(),
                ));
                return;
            }
            let owner_name = type_short_name(&self_ty, &self.structs, &self.enums);
            for it in &imp.items {
                if let Item::Fn(f) = it {
                    let fid = RawFnId(self.fns.len());
                    self.fns.push(RawFnDef {
                        id: fid,
                        module_id: mod_id,
                        name: f.name.clone(),
                        qual_name: format!("{owner_name}::{}", f.name),
                        is_pub: f.visibility.is_pub(),
                        is_async: f.is_async,
                        generic_params: Vec::new(),
                        receiver: ReceiverKind::None,
                        params: Vec::new(),
                        ret_ty: InferTy::Unit,
                        impl_iter_ret: None,
                        body: f.body.clone(),
                        owner_self_ty: Some(self_ty.clone()),
                        impl_trait: None,
                        assoc_types: BTreeMap::new(),
                        span: f.span,
                    });
                    self.resolve_fn_sig(mod_id, fid, f, Some(&self_ty), &gp, None, None, diags);
                    let candidates = self
                        .inherent_methods
                        .entry(key.clone())
                        .or_default()
                        .entry(f.name.clone())
                        .or_default();
                    let overlaps_existing = candidates.iter().any(|existing_fid| {
                        self.fns[existing_fid.0]
                            .owner_self_ty
                            .as_ref()
                            .is_none_or(|other_self| impl_self_tys_overlap(other_self, &self_ty))
                    });
                    if overlaps_existing {
                        diags.push(Diagnostic::new(
                            "T0100",
                            format!("duplicate method `{}` on `{owner_name}`", f.name),
                            f.name_span,
                        ));
                    } else {
                        candidates.push(fid);
                    }
                }
            }
        }
    }

    fn validate_derives(&self, diags: &mut Vec<Diagnostic>) {
        for s in &self.structs {
            let has_copy = s.derives.contains(&DeriveKind::Copy);
            let has_clone = s.derives.contains(&DeriveKind::Clone);
            let has_peq = s.derives.contains(&DeriveKind::PartialEq);
            let has_eq = s.derives.contains(&DeriveKind::Eq);
            let has_pord = s.derives.contains(&DeriveKind::PartialOrd);
            let has_ord = s.derives.contains(&DeriveKind::Ord);

            if has_copy && !has_clone {
                diags.push(
                    Diagnostic::new(
                        "T0108",
                        format!("`#[derive(Copy)]` on `{}` requires `Clone`", s.name),
                        s.span,
                    )
                    .with_help("change `#[derive(Copy)]` to `#[derive(Copy, Clone)]`"),
                );
            }
            if has_eq && !has_peq {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(Eq)]` on `{}` requires `PartialEq`", s.name),
                    s.span,
                ));
            }
            if has_pord && !has_peq {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(PartialOrd)]` on `{}` requires `PartialEq`", s.name),
                    s.span,
                ));
            }
            if has_ord && (!has_pord || !has_eq) {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(Ord)]` on `{}` requires `PartialOrd` and `Eq`", s.name),
                    s.span,
                ));
            }
        }
        for e in &self.enums {
            if e.derives.contains(&DeriveKind::Copy) && !e.derives.contains(&DeriveKind::Clone) {
                diags.push(
                    Diagnostic::new(
                        "T0108",
                        format!("`#[derive(Copy)]` on `{}` requires `Clone`", e.name),
                        e.span,
                    )
                    .with_help("change `#[derive(Copy)]` to `#[derive(Copy, Clone)]`"),
                );
            }
            if e.derives.contains(&DeriveKind::Default) {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(Default)]` on enum `{}` is not supported in Tine", e.name),
                    e.span,
                ));
            }
            if e.derives.contains(&DeriveKind::Eq) && !e.derives.contains(&DeriveKind::PartialEq) {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(Eq)]` on `{}` requires `PartialEq`", e.name),
                    e.span,
                ));
            }
            if e.derives.contains(&DeriveKind::PartialOrd)
                && !e.derives.contains(&DeriveKind::PartialEq)
            {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(PartialOrd)]` on `{}` requires `PartialEq`", e.name),
                    e.span,
                ));
            }
            if e.derives.contains(&DeriveKind::Ord)
                && (!e.derives.contains(&DeriveKind::PartialOrd)
                    || !e.derives.contains(&DeriveKind::Eq))
            {
                diags.push(Diagnostic::new(
                    "T0108",
                    format!("`#[derive(Ord)]` on `{}` requires `PartialOrd` and `Eq`", e.name),
                    e.span,
                ));
            }
        }
    }
}

fn collect_lib_refs_in_items(items: &[Item], out: &mut Vec<(String, Span)>) {
    for item in items {
        match item {
            Item::Use(u) => {
                for flat in u.tree.flatten() {
                    if flat.segments.first().map(String::as_str) == Some("lib")
                        && let Some(mod_name) = flat.segments.get(1)
                    {
                        out.push((mod_name.clone(), flat.span));
                    }
                }
            }
            Item::Mod(m) => {
                if let Some(sub) = &m.items {
                    collect_lib_refs_in_items(sub, out);
                }
            }
            Item::Fn(f) => {
                collect_lib_refs_in_generic_params(&f.generic_params, out);
                collect_lib_refs_in_where_clause(&f.where_clause, out);
                for p in &f.params {
                    if let FnParam::Typed(tp) = p {
                        collect_lib_refs_in_ty(&tp.ty, out);
                    }
                }
                if let Some(rt) = &f.ret_ty {
                    collect_lib_refs_in_ty(rt, out);
                }
                if let Some(b) = &f.body {
                    collect_lib_refs_in_block(b, out);
                }
            }
            Item::Struct(s) => {
                collect_lib_refs_in_generic_params(&s.generic_params, out);
                collect_lib_refs_in_where_clause(&s.where_clause, out);
                match &s.kind {
                    StructKind::Named(fields) => {
                        for f in fields {
                            collect_lib_refs_in_ty(&f.ty, out);
                        }
                    }
                    StructKind::Tuple(fields) => {
                        for f in fields {
                            collect_lib_refs_in_ty(&f.ty, out);
                        }
                    }
                    StructKind::Unit => {}
                }
            }
            Item::Enum(e) => {
                collect_lib_refs_in_generic_params(&e.generic_params, out);
                collect_lib_refs_in_where_clause(&e.where_clause, out);
                for v in &e.variants {
                    match &v.kind {
                        StructKind::Named(fields) => {
                            for f in fields {
                                collect_lib_refs_in_ty(&f.ty, out);
                            }
                        }
                        StructKind::Tuple(fields) => {
                            for f in fields {
                                collect_lib_refs_in_ty(&f.ty, out);
                            }
                        }
                        StructKind::Unit => {}
                    }
                }
            }
            Item::Trait(tr) => {
                collect_lib_refs_in_generic_params(&tr.generic_params, out);
                collect_lib_refs_in_where_clause(&tr.where_clause, out);
                for b in &tr.supertraits {
                    collect_lib_refs_in_bound(b, out);
                }
                collect_lib_refs_in_items(&tr.items, out);
            }
            Item::TypeAlias(ta) => {
                collect_lib_refs_in_generic_params(&ta.generic_params, out);
                collect_lib_refs_in_where_clause(&ta.where_clause, out);
                if let Some(ty) = &ta.ty {
                    collect_lib_refs_in_ty(ty, out);
                }
            }
            Item::Impl(imp) => {
                collect_lib_refs_in_generic_params(&imp.generic_params, out);
                collect_lib_refs_in_where_clause(&imp.where_clause, out);
                if let Some(tp) = &imp.trait_path {
                    collect_lib_refs_in_path(tp, out);
                }
                collect_lib_refs_in_ty(&imp.self_ty, out);
                collect_lib_refs_in_items(&imp.items, out);
            }
            Item::Const(c) => {
                collect_lib_refs_in_ty(&c.ty, out);
                if let Some(v) = &c.value {
                    collect_lib_refs_in_expr(v, out);
                }
            }
            Item::Static(s) => {
                collect_lib_refs_in_ty(&s.ty, out);
                if let Some(v) = &s.value {
                    collect_lib_refs_in_expr(v, out);
                }
            }
            _ => {}
        }
    }
}

fn impl_self_tys_overlap(a: &InferTy, b: &InferTy) -> bool {
    match (a, b) {
        (InferTy::GenericParam { .. } | InferTy::TyVar(_) | InferTy::Error, _)
        | (_, InferTy::GenericParam { .. } | InferTy::TyVar(_) | InferTy::Error) => true,
        (InferTy::Struct { id: id1, args: a1 }, InferTy::Struct { id: id2, args: a2 }) => {
            id1 == id2
                && a1.len() == a2.len()
                && a1.iter().zip(a2).all(|(x, y)| impl_self_tys_overlap(x, y))
        }
        (InferTy::Enum { id: id1, args: a1 }, InferTy::Enum { id: id2, args: a2 }) => {
            id1 == id2
                && a1.len() == a2.len()
                && a1.iter().zip(a2).all(|(x, y)| impl_self_tys_overlap(x, y))
        }
        (InferTy::Tuple(e1), InferTy::Tuple(e2)) => {
            e1.len() == e2.len()
                && e1.iter().zip(e2).all(|(x, y)| impl_self_tys_overlap(x, y))
        }
        (InferTy::Ref { is_mut: m1, inner: i1 }, InferTy::Ref { is_mut: m2, inner: i2 }) => {
            m1 == m2 && impl_self_tys_overlap(i1, i2)
        }
        (InferTy::Slice(i1), InferTy::Slice(i2))
        | (InferTy::Vec(i1), InferTy::Vec(i2))
        | (InferTy::Option(i1), InferTy::Option(i2))
        | (InferTy::Box(i1), InferTy::Box(i2))
        | (InferTy::Rc(i1), InferTy::Rc(i2))
        | (InferTy::Weak(i1), InferTy::Weak(i2))
        | (InferTy::RefCell(i1), InferTy::RefCell(i2))
        | (InferTy::Cell(i1), InferTy::Cell(i2))
        | (InferTy::BTreeSet(i1), InferTy::BTreeSet(i2))
        | (InferTy::HashSet(i1), InferTy::HashSet(i2))
        | (InferTy::Future(i1), InferTy::Future(i2)) => impl_self_tys_overlap(i1, i2),
        (InferTy::Array { elem: e1, len: l1 }, InferTy::Array { elem: e2, len: l2 }) => {
            l1 == l2 && impl_self_tys_overlap(e1, e2)
        }
        (InferTy::Result { ok: o1, err: e1 }, InferTy::Result { ok: o2, err: e2 }) => {
            impl_self_tys_overlap(o1, o2) && impl_self_tys_overlap(e1, e2)
        }
        (
            InferTy::BTreeMap { key: k1, val: v1 },
            InferTy::BTreeMap { key: k2, val: v2 },
        )
        | (
            InferTy::HashMap { key: k1, val: v1 },
            InferTy::HashMap { key: k2, val: v2 },
        ) => impl_self_tys_overlap(k1, k2) && impl_self_tys_overlap(v1, v2),
        _ => a == b,
    }
}

fn collect_lib_refs_in_generic_params(params: &[GenericParam], out: &mut Vec<(String, Span)>) {
    for p in params {
        if let GenericParam::Type(tp) = p {
            for b in &tp.bounds {
                collect_lib_refs_in_bound(b, out);
            }
            if let Some(def) = &tp.default {
                collect_lib_refs_in_ty(def, out);
            }
        }
    }
}

fn collect_lib_refs_in_where_clause(preds: &[WherePred], out: &mut Vec<(String, Span)>) {
    for pred in preds {
        if let WherePredKind::Type { ty, bounds } = &pred.kind {
            collect_lib_refs_in_ty(ty, out);
            for b in bounds {
                collect_lib_refs_in_bound(b, out);
            }
        }
    }
}

fn collect_lib_refs_in_bound(bound: &TypeBound, out: &mut Vec<(String, Span)>) {
    if let TypeBound::Trait { path, .. } = bound {
        collect_lib_refs_in_path(path, out);
    }
}

fn collect_lib_refs_in_pat(pat: &Pat, out: &mut Vec<(String, Span)>) {
    match pat {
        Pat::Path { path, .. } => collect_lib_refs_in_path(path, out),
        Pat::TupleStruct { path, elems, .. } => {
            collect_lib_refs_in_path(path, out);
            for e in elems {
                collect_lib_refs_in_pat(e, out);
            }
        }
        Pat::Struct { path, fields, .. } => {
            collect_lib_refs_in_path(path, out);
            for f in fields {
                collect_lib_refs_in_pat(&f.pat, out);
            }
        }
        Pat::Tuple { elems, .. } | Pat::Slice { elems, .. } | Pat::Or { pats: elems, .. } => {
            for e in elems {
                collect_lib_refs_in_pat(e, out);
            }
        }
        Pat::Ident { subpat: Some(p), .. } | Pat::Ref { pat: p, .. } | Pat::Paren { pat: p, .. } => {
            collect_lib_refs_in_pat(p, out);
        }
        Pat::Range { start, end, .. } => {
            if let Some(s) = start {
                collect_lib_refs_in_pat(s, out);
            }
            if let Some(e) = end {
                collect_lib_refs_in_pat(e, out);
            }
        }
        _ => {}
    }
}

fn collect_lib_refs_in_path(path: &Path, out: &mut Vec<(String, Span)>) {
    if let Some(qs) = &path.qualified_self {
        collect_lib_refs_in_ty(&qs.ty, out);
        if let Some(tr) = &qs.as_trait {
            collect_lib_refs_in_path(tr, out);
        }
    }
    if path.segments.first().map(|s| s.ident.as_str()) == Some("lib")
        && let Some(seg) = path.segments.get(1)
    {
        out.push((seg.ident.clone(), path.span));
    }
    for s in &path.segments {
        match &s.args {
            Some(PathArgs::AngleBracketed { args, .. }) => {
                for a in args {
                    match a {
                        GenericArg::Type(t) => collect_lib_refs_in_ty(t, out),
                        GenericArg::Const { expr, .. } => collect_lib_refs_in_expr(expr, out),
                        GenericArg::AssocType { ty, bounds, .. } => {
                            if let Some(t) = ty {
                                collect_lib_refs_in_ty(t, out);
                            }
                            for b in bounds {
                                collect_lib_refs_in_bound(b, out);
                            }
                        }
                        GenericArg::Lifetime { .. } => {}
                    }
                }
            }
            Some(PathArgs::Parenthesized { inputs, output, .. }) => {
                for t in inputs {
                    collect_lib_refs_in_ty(t, out);
                }
                if let Some(ret) = output {
                    collect_lib_refs_in_ty(ret, out);
                }
            }
            None => {}
        }
    }
}

fn collect_lib_refs_in_ty(ty: &Ty, out: &mut Vec<(String, Span)>) {
    match ty {
        Ty::Path(p) => collect_lib_refs_in_path(p, out),
        Ty::Ref { inner, .. }
        | Ty::RawPtr { inner, .. }
        | Ty::Slice { inner, .. }
        | Ty::Paren { inner, .. }
        | Ty::For { inner, .. } => collect_lib_refs_in_ty(inner, out),
        Ty::Array { inner, len, .. } => {
            collect_lib_refs_in_ty(inner, out);
            if let Some(l) = len {
                collect_lib_refs_in_expr(l, out);
            }
        }
        Ty::Tuple { elems, .. } => {
            for e in elems {
                collect_lib_refs_in_ty(e, out);
            }
        }
        Ty::ImplTrait { bounds, .. } | Ty::DynTrait { bounds, .. } => {
            for b in bounds {
                collect_lib_refs_in_bound(b, out);
            }
        }
        Ty::FnPtr { params, ret, .. } => {
            for p in params {
                collect_lib_refs_in_ty(p, out);
            }
            if let Some(r) = ret {
                collect_lib_refs_in_ty(r, out);
            }
        }
        _ => {}
    }
}

fn collect_lib_refs_in_block(block: &Block, out: &mut Vec<(String, Span)>) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Let(ls) => {
                collect_lib_refs_in_pat(&ls.pat, out);
                if let Some(ty) = &ls.ty {
                    collect_lib_refs_in_ty(ty, out);
                }
                if let Some(init) = &ls.init {
                    collect_lib_refs_in_expr(init, out);
                }
                if let Some(eb) = &ls.else_branch {
                    collect_lib_refs_in_block(eb, out);
                }
            }
            Stmt::Expr(e, _) => collect_lib_refs_in_expr(e, out),
            Stmt::Item(it) => collect_lib_refs_in_items(std::slice::from_ref(it.as_ref()), out),
            Stmt::Empty => {}
        }
    }
    if let Some(tail) = &block.tail_expr {
        collect_lib_refs_in_expr(tail, out);
    }
}

fn collect_lib_refs_in_expr(expr: &Expr, out: &mut Vec<(String, Span)>) {
    match expr {
        Expr::Path(p) => collect_lib_refs_in_path(p, out),
        Expr::Call { callee, args, .. } => {
            collect_lib_refs_in_expr(callee, out);
            for a in args {
                collect_lib_refs_in_expr(a, out);
            }
        }
        Expr::MethodCall {
            receiver,
            turbofish,
            args,
            ..
        } => {
            collect_lib_refs_in_expr(receiver, out);
            for a in turbofish {
                if let GenericArg::Type(t) = a {
                    collect_lib_refs_in_ty(t, out);
                }
            }
            for a in args {
                collect_lib_refs_in_expr(a, out);
            }
        }
        Expr::Field { base, .. }
        | Expr::Unary { expr: base, .. }
        | Expr::Reference { expr: base, .. }
        | Expr::RawRef { expr: base, .. }
        | Expr::Try { expr: base, .. }
        | Expr::Await { expr: base, .. }
        | Expr::Paren { expr: base, .. } => collect_lib_refs_in_expr(base, out),
        Expr::Cast { expr: base, ty, .. } => {
            collect_lib_refs_in_expr(base, out);
            collect_lib_refs_in_ty(ty, out);
        }
        Expr::Index { base, index, .. } | Expr::Binary { lhs: base, rhs: index, .. } => {
            collect_lib_refs_in_expr(base, out);
            collect_lib_refs_in_expr(index, out);
        }
        Expr::Tuple { elems, .. } | Expr::Array { kind: ArrayKind::List(elems), .. } => {
            for e in elems {
                collect_lib_refs_in_expr(e, out);
            }
        }
        Expr::Array {
            kind: ArrayKind::Repeat { value, count },
            ..
        } => {
            collect_lib_refs_in_expr(value, out);
            collect_lib_refs_in_expr(count, out);
        }
        Expr::StructLit { path, fields, rest, .. } => {
            collect_lib_refs_in_path(path, out);
            for f in fields {
                collect_lib_refs_in_expr(&f.value, out);
            }
            if let Some(r) = rest {
                collect_lib_refs_in_expr(r, out);
            }
        }
        Expr::Block(b) => collect_lib_refs_in_block(b, out),
        Expr::If { cond, then_branch, else_branch, .. } => {
            collect_lib_refs_in_expr(cond, out);
            collect_lib_refs_in_block(then_branch, out);
            if let Some(eb) = else_branch {
                collect_lib_refs_in_expr(eb, out);
            }
        }
        Expr::Let { pat, expr: scrut, .. } => {
            collect_lib_refs_in_pat(pat, out);
            collect_lib_refs_in_expr(scrut, out);
        }
        Expr::Match { expr: e, arms, .. } => {
            collect_lib_refs_in_expr(e, out);
            for a in arms {
                collect_lib_refs_in_pat(&a.pat, out);
                if let Some(g) = &a.guard {
                    collect_lib_refs_in_expr(g, out);
                }
                collect_lib_refs_in_expr(&a.body, out);
            }
        }
        Expr::Loop { body, .. } => collect_lib_refs_in_block(body, out),
        Expr::While { cond, body, .. } => {
            collect_lib_refs_in_expr(cond, out);
            collect_lib_refs_in_block(body, out);
        }
        Expr::For { pat, iter, body, .. } => {
            collect_lib_refs_in_pat(pat, out);
            collect_lib_refs_in_expr(iter, out);
            collect_lib_refs_in_block(body, out);
        }
        Expr::Closure { params, ret_ty, body, .. } => {
            for p in params {
                collect_lib_refs_in_pat(&p.pat, out);
                if let Some(ty) = &p.ty {
                    collect_lib_refs_in_ty(ty, out);
                }
            }
            if let Some(rt) = ret_ty {
                collect_lib_refs_in_ty(rt, out);
            }
            collect_lib_refs_in_expr(body, out);
        }
        Expr::Range { start, end, .. } => {
            if let Some(s) = start {
                collect_lib_refs_in_expr(s, out);
            }
            if let Some(e) = end {
                collect_lib_refs_in_expr(e, out);
            }
        }
        Expr::MacroCall(mc) => {
            match &mc.args {
                MacroArgs::Exprs(exprs) => {
                    for e in exprs {
                        collect_lib_refs_in_expr(e, out);
                    }
                }
                MacroArgs::Repeat { value, count } => {
                    collect_lib_refs_in_expr(value, out);
                    collect_lib_refs_in_expr(count, out);
                }
                MacroArgs::Format {
                    writer,
                    template_expr,
                    args,
                    ..
                } => {
                    if let Some(w) = writer {
                        collect_lib_refs_in_expr(w, out);
                    }
                    if let Some(te) = template_expr {
                        collect_lib_refs_in_expr(te, out);
                    }
                    for a in args {
                        collect_lib_refs_in_expr(&a.value, out);
                    }
                }
                MacroArgs::Assert {
                    cond,
                    template_expr,
                    args,
                    ..
                } => {
                    collect_lib_refs_in_expr(cond, out);
                    if let Some(te) = template_expr {
                        collect_lib_refs_in_expr(te, out);
                    }
                    for a in args {
                        collect_lib_refs_in_expr(&a.value, out);
                    }
                }
                MacroArgs::AssertEq {
                    left,
                    right,
                    template_expr,
                    args,
                    ..
                } => {
                    collect_lib_refs_in_expr(left, out);
                    collect_lib_refs_in_expr(right, out);
                    if let Some(te) = template_expr {
                        collect_lib_refs_in_expr(te, out);
                    }
                    for a in args {
                        collect_lib_refs_in_expr(&a.value, out);
                    }
                }
                MacroArgs::AssertMatches {
                    expr,
                    pat,
                    guard,
                    template_expr,
                    args,
                    ..
                } => {
                    collect_lib_refs_in_expr(expr, out);
                    collect_lib_refs_in_pat(pat, out);
                    if let Some(g) = guard {
                        collect_lib_refs_in_expr(g, out);
                    }
                    if let Some(te) = template_expr {
                        collect_lib_refs_in_expr(te, out);
                    }
                    for a in args {
                        collect_lib_refs_in_expr(&a.value, out);
                    }
                }
                MacroArgs::Matches { expr, pat, guard } => {
                    collect_lib_refs_in_expr(expr, out);
                    collect_lib_refs_in_pat(pat, out);
                    if let Some(g) = guard {
                        collect_lib_refs_in_expr(g, out);
                    }
                }
                MacroArgs::Raw(_) => {}
            }
        }
        Expr::Break { value: Some(v), .. } | Expr::Return { value: Some(v), .. } => {
            collect_lib_refs_in_expr(v, out);
        }
        _ => {}
    }
}

fn collect_use_decls<'a>(
    mod_id: ModuleId,
    items: &'a [Item],
    res: &ResolvedProgram,
    out: &mut Vec<(ModuleId, &'a UseDecl)>,
) {
    for it in items {
        match it {
            Item::Use(u) => out.push((mod_id, u)),
            Item::Mod(m) => {
                if let Some(sub) = &m.items
                    && let Some(&(sub_id, _)) = res.modules[mod_id.0].submods.get(&m.name)
                {
                    collect_use_decls(sub_id, sub, res, out);
                }
            }
            _ => {}
        }
    }
}

fn collect_module_item_slices<'a>(
    mod_id: ModuleId,
    items: &'a [Item],
    res: &ResolvedProgram,
    out: &mut Vec<(ModuleId, &'a [Item])>,
) {
    out.push((mod_id, items));
    for it in items {
        if let Item::Mod(m) = it
            && let Some(sub) = &m.items
            && let Some(&(sub_id, _)) = res.modules[mod_id.0].submods.get(&m.name)
        {
            collect_module_item_slices(sub_id, sub, res, out);
        }
    }
}

fn parse_derives(attrs: &[Attr]) -> Vec<DeriveKind> {
    let mut out = Vec::new();
    for attr in attrs {
        if attr.name == "derive"
            && let Some(items) = attr.meta_list_items()
        {
            for item in items {
                if let Some(d) = DeriveKind::from_name(&item)
                    && !out.contains(&d)
                {
                    out.push(d);
                }
            }
        }
    }
    out
}

pub fn lookup_builtin_type_name(name: &str, has_prelude: bool) -> Option<BuiltinTypeTarget> {
    match name {
        "bool" => Some(BuiltinTypeTarget::Bool),
        "char" => Some(BuiltinTypeTarget::Char),
        "i8" => Some(BuiltinTypeTarget::I8),
        "i16" => Some(BuiltinTypeTarget::I16),
        "i32" => Some(BuiltinTypeTarget::I32),
        "i64" => Some(BuiltinTypeTarget::I64),
        "i128" => Some(BuiltinTypeTarget::I128),
        "isize" => Some(BuiltinTypeTarget::Isize),
        "u8" => Some(BuiltinTypeTarget::U8),
        "u16" => Some(BuiltinTypeTarget::U16),
        "u32" => Some(BuiltinTypeTarget::U32),
        "u64" => Some(BuiltinTypeTarget::U64),
        "u128" => Some(BuiltinTypeTarget::U128),
        "usize" => Some(BuiltinTypeTarget::Usize),
        "f32" => Some(BuiltinTypeTarget::F32),
        "f64" => Some(BuiltinTypeTarget::F64),
        "str" => Some(BuiltinTypeTarget::Str),
        "String" => Some(BuiltinTypeTarget::String),
        "Vec" => Some(BuiltinTypeTarget::Vec),
        "Option" => Some(BuiltinTypeTarget::Option),
        "Result" => Some(if has_prelude {
            BuiltinTypeTarget::TineResultAlias
        } else {
            BuiltinTypeTarget::Result
        }),
        "Box" => Some(BuiltinTypeTarget::Box),
        _ if has_prelude => match name {
            "BTreeMap" => Some(BuiltinTypeTarget::BTreeMap),
            "BTreeSet" => Some(BuiltinTypeTarget::BTreeSet),
            "HashMap" => Some(BuiltinTypeTarget::HashMap),
            "HashSet" => Some(BuiltinTypeTarget::HashSet),
            "TineError" => Some(BuiltinTypeTarget::TineError),
            "JsonValue" => Some(BuiltinTypeTarget::JsonValue),
            "Regex" => Some(BuiltinTypeTarget::Regex),
            "Match" => Some(BuiltinTypeTarget::RegexMatch),
            "Captures" => Some(BuiltinTypeTarget::Captures),
            other => CapTyKind::from_name(other).map(BuiltinTypeTarget::Cap),
        },
        _ => None,
    }
}

pub fn lookup_builtin_enum_variant(bt: BuiltinTypeTarget, name: &str) -> Option<ResolvedValueTarget> {
    match bt {
        BuiltinTypeTarget::Option => match name {
            "Some" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::Some }),
            "None" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::None }),
            _ => None,
        },
        BuiltinTypeTarget::Result | BuiltinTypeTarget::TineResultAlias => match name {
            "Ok" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::Ok }),
            "Err" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::Err }),
            _ => None,
        },
        BuiltinTypeTarget::Ordering => match name {
            "Less" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::OrderingLess }),
            "Equal" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::OrderingEqual }),
            "Greater" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::OrderingGreater }),
            _ => None,
        },
        BuiltinTypeTarget::FmtAlignment => match name {
            "Left" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::FmtAlignmentLeft }),
            "Right" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::FmtAlignmentRight }),
            "Center" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::FmtAlignmentCenter }),
            _ => None,
        },
        BuiltinTypeTarget::DiffTag => match name {
            "Equal" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::DiffTagEqual }),
            "Delete" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::DiffTagDelete }),
            "Insert" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::DiffTagInsert }),
            _ => None,
        },
        BuiltinTypeTarget::JsonValue => match name {
            "Null" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonNull }),
            "Bool" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonBool }),
            "Int" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonInt }),
            "Float" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonFloat }),
            "String" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonString }),
            "Array" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonArray }),
            "Object" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::JsonObject }),
            _ => None,
        },
        BuiltinTypeTarget::Cap(CapTyKind::Grant) => match name {
            "Dir" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::GrantDir }),
            "File" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::GrantFile }),
            "Vc" => Some(ResolvedValueTarget::BuiltinVariant { kind: BuiltinVariantRef::GrantVc }),
            _ => None,
        },
        BuiltinTypeTarget::TineError => {
            if builtins().tine_error_variants.contains(name) {
                Some(ResolvedValueTarget::BuiltinVariant {
                    kind: BuiltinVariantRef::TineError(name.to_string()),
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

fn infer_ty_mentions_self(ty: &InferTy) -> bool {
    match ty {
        InferTy::SelfTy => true,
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
        | InferTy::Future(t) => infer_ty_mentions_self(t),
        InferTy::Result { ok, err } => infer_ty_mentions_self(ok) || infer_ty_mentions_self(err),
        InferTy::BTreeMap { key, val } | InferTy::HashMap { key, val } => {
            infer_ty_mentions_self(key) || infer_ty_mentions_self(val)
        }
        InferTy::Tuple(elems) => elems.iter().any(infer_ty_mentions_self),
        InferTy::Struct { args, .. }
        | InferTy::Enum { args, .. }
        | InferTy::DynTrait { args, .. } => args.iter().any(infer_ty_mentions_self),
        InferTy::FnPtr { params, ret }
        | InferTy::DynFn { params, ret, .. }
        | InferTy::ImplFn { params, ret, .. } => {
            params.iter().any(infer_ty_mentions_self) || infer_ty_mentions_self(ret)
        }
        _ => false,
    }
}

fn pat_simple_name(pat: &Pat) -> String {
    match pat.peel_parens() {
        Pat::Ident { name, .. } => name.clone(),
        _ => "_arg".to_string(),
    }
}

pub(crate) fn eval_const_usize(expr: &Expr) -> Option<usize> {
    match expr.peel_parens() {
        Expr::Lit(Lit::Int(i)) => i.value.and_then(|v| usize::try_from(v).ok()),
        _ => None,
    }
}

fn eval_const_i64(expr: &Expr) -> Option<i64> {
    match expr.peel_parens() {
        Expr::Lit(Lit::Int(i)) => i.value.and_then(|v| i64::try_from(v).ok()),
        Expr::Unary { op: UnaryOp::Neg, expr: inner, .. } => {
            eval_const_i64(inner).and_then(|v| v.checked_neg())
        }
        _ => None,
    }
}

pub fn type_short_name(ty: &InferTy, structs: &[RawStructDef], enums: &[RawEnumDef]) -> String {
    match ty {
        InferTy::Struct { id, .. } => structs.get(id.0).map(|s| s.name.clone()).unwrap_or_default(),
        InferTy::Enum { id, .. } => enums.get(id.0).map(|e| e.name.clone()).unwrap_or_default(),
        _ => crate::types::format_infer_ty(ty),
    }
}
