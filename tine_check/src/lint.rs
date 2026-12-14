use std::collections::{BTreeMap, BTreeSet};
use tine_proto::CapProfile;
use tine_syntax::Span;
use tine_syntax::ast::*;

use crate::diag::Diagnostic;
use crate::generated_caps::CAP_TYPES;

/// The 15 built-in macros permitted in Tine (§2.3).
pub const ALLOWED_MACROS: &[&str] = &[
    "println",
    "eprintln",
    "print",
    "format",
    "write",
    "writeln",
    "vec",
    "assert",
    "assert_eq",
    "assert_ne",
    "assert_matches",
    "matches",
    "panic",
    "unreachable",
    "todo",
];

pub(crate) fn allowed_macro_name(path: &Path) -> Option<&str> {
    path.builtin_macro_name().or_else(|| path.as_ident())
}

/// Supported traits for `#[derive(...)]` in Tine.
pub const ALLOWED_DERIVES: &[&str] = &[
    "Copy",
    "Clone",
    "Debug",
    "PartialEq",
    "Eq",
    "PartialOrd",
    "Ord",
    "Hash",
    "Default",
];

const FORBIDDEN_SYNC_CONCURRENCY_TYPES: &[&str] = &[
    "Arc",
    "UnsafeCell",
    "Mutex",
    "RwLock",
    "OnceLock",
    "LazyLock",
    "Barrier",
    "Condvar",
    "Once",
    "AtomicBool",
    "AtomicIsize",
    "AtomicUsize",
    "AtomicI8",
    "AtomicI16",
    "AtomicI32",
    "AtomicI64",
    "AtomicU8",
    "AtomicU16",
    "AtomicU32",
    "AtomicU64",
    "AtomicPtr",
];

/// Runs the T1 subset linter (§2.3) over `program`, pushing `T0001`–`T0015`
/// diagnostics into `diags`.
pub fn lint_program(program: &Program, diags: &mut Vec<Diagnostic>) {
    lint_program_with_profile(program, CapProfile::default(), diags);
}

/// Runs the T1 subset linter (§2.3) over `program` under `profile`, pushing
/// `T0001`–`T0015` diagnostics into `diags`.
pub fn lint_program_with_profile(
    program: &Program,
    profile: CapProfile,
    diags: &mut Vec<Diagnostic>,
) {
    lint_program_with_lib_exports_and_profile(program, &BTreeMap::new(), profile, diags);
}

/// Runs the T1 subset linter with known exported item names from loaded `lib::<mod>` modules.
pub fn lint_program_with_lib_exports(
    program: &Program,
    lib_exports: &BTreeMap<String, Vec<String>>,
    diags: &mut Vec<Diagnostic>,
) {
    lint_program_with_lib_exports_and_profile(program, lib_exports, CapProfile::default(), diags);
}

/// Runs the T1 subset linter with known exported item names from loaded `lib::<mod>` modules
/// under the given capability `profile`.
pub fn lint_program_with_lib_exports_and_profile(
    program: &Program,
    lib_exports: &BTreeMap<String, Vec<String>>,
    profile: CapProfile,
    diags: &mut Vec<Diagnostic>,
) {
    let mut inline_mod_exports = BTreeMap::new();
    collect_inline_mod_exports(&program.items, &[], &mut inline_mod_exports);
    let mut linter = Linter::new(diags, lib_exports, inline_mod_exports, profile);
    linter.check_attrs(&program.attrs, AttrTarget::Other);
    linter.push_module_items(&program.items);
    for item in &program.items {
        linter.check_item(item, false);
    }
    linter.pop_scope();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrTarget {
    StructOrEnum,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TyPos {
    StructOrEnumField,
    FnParam,
    FnReturn { is_pub: bool, in_trait: bool },
    Other,
}

struct Linter<'a> {
    diags: &'a mut Vec<Diagnostic>,
    lib_exports: &'a BTreeMap<String, Vec<String>>,
    inline_mod_exports: BTreeMap<Vec<String>, BTreeSet<String>>,
    mod_path: Vec<String>,
    profile: CapProfile,
    scopes: Vec<BTreeSet<String>>,
    use_aliases: Vec<BTreeMap<String, Vec<String>>>,
    in_async_ctx: bool,
}

impl<'a> Linter<'a> {
    fn new(
        diags: &'a mut Vec<Diagnostic>,
        lib_exports: &'a BTreeMap<String, Vec<String>>,
        inline_mod_exports: BTreeMap<Vec<String>, BTreeSet<String>>,
        profile: CapProfile,
    ) -> Self {
        let mut root = BTreeSet::new();
        for name in [
            // Allowed path roots
            "tine_std",
            "core",
            "std",
            "crate",
            "self",
            "super",
            "lib",
            "Self",
            // Built-in & prelude types / traits / primitives
            "bool",
            "char",
            "i8",
            "i16",
            "i32",
            "i64",
            "i128",
            "isize",
            "u8",
            "u16",
            "u32",
            "u64",
            "u128",
            "usize",
            "f32",
            "f64",
            "str",
            "String",
            "Vec",
            "Option",
            "Result",
            "Box",
            "BTreeMap",
            "BTreeSet",
            "HashMap",
            "HashSet",
            "Ordering",
            "Iterator",
            "IntoIterator",
            "From",
            "Into",
            "TryFrom",
            "TryInto",
            "Clone",
            "Copy",
            "Debug",
            "Display",
            "ToString",
            "PartialEq",
            "Eq",
            "PartialOrd",
            "Ord",
            "Hash",
            "Default",
            "DoubleEndedIterator",
            "ExactSizeIterator",
            "FromIterator",
            "Future",
            "IntoFuture",
            "Fn",
            "FnMut",
            "FnOnce",
            "TineError",
            "TineJson",
            "JsonValue",
            "Value",
            "Regex",
            "Match",
            "Captures",
            "DiffLine",
            "DiffTag",
            "Cx",
        ] {
            root.insert(name.to_string());
        }
        for cap in CAP_TYPES {
            root.insert(cap.name.to_string());
        }
        Self {
            diags,
            lib_exports,
            inline_mod_exports,
            mod_path: Vec::new(),
            profile,
            scopes: vec![root],
            use_aliases: vec![BTreeMap::new()],
            in_async_ctx: false,
        }
    }

    fn emit(&mut self, code: &str, msg: impl Into<String>, span: Span, help: impl Into<String>) {
        self.diags
            .push(Diagnostic::new(code, msg, span).with_help(help));
    }

    fn push_scope(&mut self) {
        self.scopes.push(BTreeSet::new());
        self.use_aliases.push(BTreeMap::new());
    }

    fn pop_scope(&mut self) {
        self.scopes.pop();
        self.use_aliases.pop();
    }

    fn insert_name(&mut self, name: impl Into<String>) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.into());
        }
    }

    fn insert_use_alias(&mut self, alias: impl Into<String>, segments: Vec<String>) {
        if let Some(top) = self.use_aliases.last_mut() {
            top.insert(alias.into(), segments);
        }
    }

    fn resolve_use_alias(&self, ident: &str) -> Option<&[String]> {
        for scope in self.use_aliases.iter().rev() {
            if let Some(target) = scope.get(ident) {
                return Some(target.as_slice());
            }
        }
        None
    }

    fn resolve_local_mod_path(&self, segs: &[String]) -> Option<Vec<String>> {
        if segs.is_empty() {
            return None;
        }
        let mut cur = match segs[0].as_str() {
            "crate" => Vec::new(),
            "self" => self.mod_path.clone(),
            "super" => {
                if self.mod_path.is_empty() {
                    return None;
                }
                let mut parent = self.mod_path.clone();
                parent.pop();
                parent
            }
            _ => {
                let mut rel = self.mod_path.clone();
                rel.push(segs[0].clone());
                rel
            }
        };
        for seg in &segs[1..] {
            match seg.as_str() {
                "self" => {}
                "super" => {
                    cur.pop()?;
                }
                _ => cur.push(seg.clone()),
            }
        }
        if self.inline_mod_exports.contains_key(&cur) {
            Some(cur)
        } else {
            None
        }
    }

    fn is_known_root(&self, ident: &str) -> bool {
        self.scopes.iter().rev().any(|s| s.contains(ident))
    }

    fn push_module_items(&mut self, items: &[Item]) {
        self.push_scope();
        for item in items {
            self.register_item_name(item);
        }
    }

    fn register_item_name(&mut self, item: &Item) {
        match item {
            Item::Struct(s) => self.insert_name(&s.name),
            Item::Enum(e) => self.insert_name(&e.name),
            Item::Trait(t) => self.insert_name(&t.name),
            Item::TypeAlias(ta) => self.insert_name(&ta.name),
            Item::Mod(m) => self.insert_name(&m.name),
            Item::Use(u) => {
                for flat in u.tree.flatten() {
                    if flat.is_glob {
                        if flat.segments.first().map(String::as_str) == Some("lib")
                            && let Some(mod_name) = flat.segments.get(1)
                            && let Some(exports) = self.lib_exports.get(mod_name)
                        {
                            for exp in exports {
                                self.insert_name(exp);
                            }
                        } else if flat.segments.first().map(String::as_str) == Some("tine_std")
                            && flat.segments.get(1).map(String::as_str) == Some("diff")
                        {
                            self.insert_name("DiffTag");
                            self.insert_name("DiffLine");
                        } else if flat.segments.first().map(String::as_str) == Some("tine_std")
                            && flat.segments.get(1).map(String::as_str) == Some("json")
                        {
                            self.insert_name("Value");
                            self.insert_name("TineJson");
                        } else if flat.segments.first().map(String::as_str) == Some("tine_std")
                            && flat.segments.get(1).map(String::as_str) == Some("regex")
                        {
                            self.insert_name("Regex");
                            self.insert_name("Match");
                            self.insert_name("Captures");
                        } else if flat.segments.first().map(String::as_str) == Some("tine_std")
                            && flat.segments.get(1).map(String::as_str) == Some("error")
                        {
                            self.insert_name("TineError");
                            self.insert_name("Result");
                        } else if flat.segments.first().map(String::as_str) == Some("std")
                            && flat.segments.get(1).map(String::as_str) == Some("cmp")
                        {
                            self.insert_name("Ordering");
                        } else if flat.segments.first().map(String::as_str) == Some("std")
                            && flat.segments.get(1).map(String::as_str) == Some("fmt")
                        {
                            for n in [
                                "Display",
                                "Debug",
                                "Formatter",
                                "Write",
                                "Alignment",
                                "Result",
                                "Error",
                                "DebugStruct",
                                "DebugTuple",
                                "DebugList",
                                "DebugSet",
                                "DebugMap",
                            ] {
                                self.insert_name(n);
                            }
                        } else if flat.segments.first().map(String::as_str) == Some("std")
                            && flat.segments.get(1).map(String::as_str) == Some("ops")
                        {
                            for n in [
                                "Add",
                                "Sub",
                                "Mul",
                                "Div",
                                "Rem",
                                "Neg",
                                "Not",
                                "BitAnd",
                                "BitOr",
                                "BitXor",
                                "Shl",
                                "Shr",
                                "AddAssign",
                                "SubAssign",
                                "MulAssign",
                                "DivAssign",
                                "RemAssign",
                                "BitAndAssign",
                                "BitOrAssign",
                                "BitXorAssign",
                                "ShlAssign",
                                "ShrAssign",
                                "Index",
                                "IndexMut",
                                "Deref",
                                "DerefMut",
                            ] {
                                self.insert_name(n);
                            }
                        } else if flat.segments.first().map(String::as_str) == Some("std")
                            && flat.segments.get(1).map(String::as_str) == Some("iter")
                        {
                            for n in [
                                "Iterator",
                                "IntoIterator",
                                "FromIterator",
                                "DoubleEndedIterator",
                                "ExactSizeIterator",
                                "once",
                                "repeat",
                                "empty",
                                "from_fn",
                                "successors",
                            ] {
                                self.insert_name(n);
                            }
                        } else if flat.segments.first().map(String::as_str) == Some("std")
                            && flat.segments.get(1).map(String::as_str) == Some("error")
                        {
                            self.insert_name("Error");
                        } else if let Some(mod_path) = self.resolve_local_mod_path(&flat.segments)
                            && let Some(exports) = self.inline_mod_exports.get(&mod_path).cloned()
                        {
                            for exp in exports {
                                self.insert_name(exp);
                            }
                        }
                    } else {
                        let bound_name = flat
                            .alias
                            .clone()
                            .or_else(|| flat.segments.last().cloned());
                        if let Some(name) = bound_name {
                            self.insert_name(&name);
                            self.insert_use_alias(name, flat.segments.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn check_attrs(&mut self, attrs: &[Attr], target: AttrTarget) {
        for attr in attrs {
            let norm_name: String = attr.name.chars().filter(|c| !c.is_whitespace()).collect();
            let simple_name = norm_name.as_str();
            match simple_name {
                "allow" | "warn" | "expect" => {
                    if attr.meta_list_items().is_none() {
                        self.emit(
                            "T0009",
                            format!("malformed `#[{simple_name}(...)]` attribute"),
                            attr.span,
                            format!("expected `#[{simple_name}(lint_name)]`"),
                        );
                    }
                    continue;
                }
                "inline" => {
                    let ok = if attr.tokens_text.trim().is_empty() {
                        true
                    } else if let Some(items) = attr.meta_list_items() {
                        items.len() == 1 && matches!(items[0].trim(), "always" | "never")
                    } else {
                        false
                    };
                    if !ok {
                        self.emit(
                            "T0009",
                            "malformed `#[inline]` attribute",
                            attr.span,
                            "use `#[inline]`, `#[inline(always)]`, or `#[inline(never)]`",
                        );
                    }
                    continue;
                }
                "must_use" | "cold" | "non_exhaustive" | "doc" => {
                    continue;
                }
                "rustfmt::skip" => {
                    continue;
                }
                _ if simple_name.starts_with("clippy::") => {
                    continue;
                }
                "deny" | "forbid" => {
                    self.emit(
                        "T0009",
                        format!("attribute `#[{simple_name}]` is forbidden in Tine"),
                        attr.span,
                        format!(
                            "`#[{simple_name}(...)]` turns warnings into errors so `rustc` could reject a program the VM accepts; use `#[warn(...)]` or `#[allow(...)]` instead"
                        ),
                    );
                    continue;
                }
                "track_caller" => {
                    self.emit(
                        "T0009",
                        "attribute `#[track_caller]` is forbidden in Tine",
                        attr.span,
                        "`#[track_caller]` changes panic file and line locations so VM panic output would differ from `rustc`",
                    );
                    continue;
                }
                "derive" if !attr.is_inner => {
                    if target != AttrTarget::StructOrEnum {
                        self.emit(
                            "T0009",
                            "`#[derive(...)]` is only allowed on struct and enum definitions",
                            attr.span,
                            "move `#[derive(...)]` onto a `struct` or `enum`",
                        );
                        continue;
                    }
                    let Some(items) = attr.meta_list_items() else {
                        self.emit(
                            "T0009",
                            "malformed `#[derive(...)]` attribute",
                            attr.span,
                            "provide one or more supported traits such as `#[derive(Debug, Clone)]`",
                        );
                        continue;
                    };
                    if items.is_empty() {
                        self.emit(
                            "T0009",
                            "empty `#[derive()]` attribute is not allowed",
                            attr.span,
                            "specify at least one supported trait or remove `#[derive()]`",
                        );
                        continue;
                    }
                    for raw_trait in items {
                        let trimmed = raw_trait.trim();
                        let simple = trimmed.rsplit("::").next().unwrap_or(trimmed).trim();
                        if !ALLOWED_DERIVES.contains(&simple) {
                            let help = match simple {
                                "Display" => {
                                    "Rust has no `Display` derive: implement `std::fmt::Display` via `impl fmt::Display for ...`, or use `#[derive(Debug)]`"
                                }
                                "Serialize" | "Deserialize" => {
                                    "remove `Serialize`/`Deserialize` derives (`serde` is unavailable in Tine); use `use tine_std::prelude::*;` and `tine_std::json::{to_json, from_json, Value}` or `impl TineJson`"
                                }
                                "Error" => {
                                    "remove `Error` derive (`thiserror` is unavailable in Tine); use `use tine_std::prelude::*;` with `tine_std::Result<T>` (`TineError`) or `impl std::fmt::Display`"
                                }
                                _ => {
                                    "supported derive traits are `Copy`, `Clone`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `Default`"
                                }
                            };
                            self.emit(
                                "T0009",
                                format!("unsupported derive trait `{trimmed}` in Tine"),
                                attr.span,
                                help,
                            );
                        }
                    }
                    continue;
                }
                _ => {
                    let help = match simple_name {
                        "serde" => {
                            "remove `#[serde(...)]`; use `use tine_std::prelude::*;` with `tine_std::json::{to_json, from_json, Value}`"
                        }
                        "error" => {
                            "remove `#[error(...)]`; use `use tine_std::prelude::*;` with `tine_std::Result<T>` (`TineError`) or `impl std::fmt::Display`"
                        }
                        _ => {
                            "only `#[derive(...)]`, `#[inline]`, `#[must_use]`, `#[cold]`, `#[doc]`, `#[allow]`/`#[warn]`/`#[expect]`, `#[non_exhaustive]`, `#[rustfmt::skip]`, and `#[clippy::...]` are allowed"
                        }
                    };
                    self.emit(
                        "T0009",
                        format!("attribute `#[{}]` is forbidden in Tine", attr.name),
                        attr.span,
                        help,
                    );
                }
            }
        }
    }

    fn check_item(&mut self, item: &Item, in_trait: bool) {
        match item {
            Item::Fn(f) => self.check_fn(f, in_trait),
            Item::Struct(s) => self.check_struct(s),
            Item::Enum(e) => self.check_enum(e),
            Item::Impl(imp) => self.check_impl(imp),
            Item::Trait(tr) => self.check_trait(tr),
            Item::Mod(m) => self.check_mod(m),
            Item::Use(u) => self.check_use(u),
            Item::Const(c) => {
                self.check_attrs(&c.attrs, AttrTarget::Other);
                self.check_ty(&c.ty, TyPos::Other);
                if let Some(val) = &c.value {
                    self.check_expr(val);
                }
            }
            Item::Static(s) => {
                self.check_attrs(&s.attrs, AttrTarget::Other);
                if s.is_unsafe {
                    self.emit(
                        "T0001",
                        "`unsafe static` declarations are forbidden in Tine",
                        s.span,
                        "remove `unsafe` and use immutable `const` or local variables",
                    );
                }
                if s.is_mut {
                    self.emit(
                        "T0007",
                        "`static mut` global mutable state is forbidden in Tine",
                        s.span,
                        "use local `let mut` bindings instead of `static mut`",
                    );
                }
                self.check_ty(&s.ty, TyPos::Other);
                if let Some(val) = &s.value {
                    self.check_expr(val);
                }
            }
            Item::TypeAlias(ta) => {
                self.check_attrs(&ta.attrs, AttrTarget::Other);
                self.push_scope();
                self.check_generic_params(&ta.generic_params);
                self.check_where_clause(&ta.where_clause);
                for b in &ta.bounds {
                    self.check_type_bound(b);
                }
                if let Some(ty) = &ta.ty {
                    self.check_ty(ty, TyPos::Other);
                }
                self.pop_scope();
            }
            Item::MacroCall(mc) => {
                self.check_attrs(&mc.attrs, AttrTarget::Other);
                self.emit(
                    "T0008",
                    format!(
                        "item macro invocation `{}!` is forbidden in Tine",
                        mc.path.joined_names()
                    ),
                    mc.span,
                    "write explicit Rust items instead of macro invocations",
                );
            }
            Item::Extern(ext) => {
                let span = ext.span();
                match ext {
                    ExternDef::Block { attrs, .. } | ExternDef::Crate { attrs, .. } => {
                        self.check_attrs(attrs, AttrTarget::Other);
                    }
                }
                self.emit(
                    "T0007",
                    "`extern` blocks and `extern crate` declarations are forbidden in Tine",
                    span,
                    "FFI is forbidden; use `cx` capability methods and `tine_std`",
                );
            }
            Item::MacroRules(mr) => {
                self.check_attrs(&mr.attrs, AttrTarget::Other);
                self.emit(
                    "T0008",
                    format!("user macro definition `{}` is forbidden in Tine", mr.name),
                    mr.span,
                    "write regular functions instead of `macro_rules!` or `macro` definitions",
                );
            }
            Item::Union(u) => {
                self.check_attrs(&u.attrs, AttrTarget::Other);
                self.emit(
                    "T0001",
                    format!("`union {}` is forbidden in Tine", u.name),
                    u.span,
                    "use `struct` or `enum` instead of `union`",
                );
            }
            Item::Unsupported { kind, span, .. } => {
                self.emit(
                    "T0014",
                    format!("unsupported item syntax `{kind}` is forbidden in Tine"),
                    *span,
                    "use standard Tine items (`fn`, `struct`, `enum`, `trait`, `impl`, `mod`, `use`, `const`, `type`)",
                );
            }
        }
    }

    fn check_fn(&mut self, f: &FnDef, in_trait: bool) {
        self.check_attrs(&f.attrs, AttrTarget::Other);
        if f.is_unsafe {
            self.emit(
                "T0001",
                format!("`unsafe fn {}` is forbidden in Tine", f.name),
                f.span,
                "remove `unsafe` from the function signature",
            );
        }
        if f.abi.is_some() {
            self.emit(
                "T0007",
                format!("`extern fn {}` is forbidden in Tine", f.name),
                f.span,
                "FFI functions are forbidden; declare a regular `fn` or `async fn`",
            );
        }
        if f.is_gen_fn {
            self.emit(
                "T0011",
                format!("generator function `gen fn {}` is forbidden in Tine", f.name),
                f.span,
                "use a regular `fn` returning `Vec<T>` or `impl Iterator<Item = T>`",
            );
        }
        if f.is_default {
            self.emit(
                "T0014",
                "trait specialization (`default fn`) is forbidden in Tine",
                f.span,
                "remove the `default` modifier",
            );
        }

        self.push_scope();
        self.check_generic_params(&f.generic_params);

        for param in &f.params {
            match param {
                FnParam::Receiver(r) => {
                    self.check_attrs(&r.attrs, AttrTarget::Other);
                    if r.lifetime.is_some() {
                        self.emit(
                            "T0002",
                            "explicit lifetime annotation on `self` receiver is forbidden in Tine",
                            r.span,
                            "use `&self` or `&mut self` without explicit lifetimes",
                        );
                    }
                    if let Some(ty) = &r.explicit_ty {
                        self.check_ty(ty, TyPos::FnParam);
                    }
                }
                FnParam::Typed(tp) => {
                    self.check_attrs(&tp.attrs, AttrTarget::Other);
                    if tp.is_variadic {
                        self.emit(
                            "T0014",
                            "C-variadic `...` parameters are forbidden in Tine",
                            tp.span,
                            "accept a slice `&[T]` or `Vec<T>` instead",
                        );
                    }
                    self.check_pat(&tp.pat);
                    self.check_ty(&tp.ty, TyPos::FnParam);
                }
            }
        }

        if let Some(ret_ty) = &f.ret_ty {
            self.check_ty(
                ret_ty,
                TyPos::FnReturn {
                    is_pub: f.visibility.is_pub(),
                    in_trait,
                },
            );
            let has_ref_self = match f.receiver() {
                Some(r) if r.is_ref => true,
                Some(r) => matches!(
                    r.explicit_ty.as_ref().map(|t| t.peel_parens()),
                    Some(Ty::Ref { .. })
                ),
                None => false,
            };
            if !has_ref_self && ty_contains_direct_ref(ret_ty) {
                self.emit(
                    "T0013",
                    format!(
                        "function `{}` cannot return a borrowed reference without `&self` or `&mut self`",
                        f.name
                    ),
                    ret_ty.span(),
                    "return an owned value such as `String` or `Vec<T>`, or make this a `&self`/`&mut self` getter method",
                );
            }
        }

        self.check_where_clause(&f.where_clause);

        if let Some(body) = &f.body {
            let prev_async = self.in_async_ctx;
            self.in_async_ctx = f.is_async;
            self.check_block(body);
            self.in_async_ctx = prev_async;
        }
        self.pop_scope();
    }

    fn check_struct(&mut self, s: &StructDef) {
        self.check_attrs(&s.attrs, AttrTarget::StructOrEnum);
        self.push_scope();
        self.check_generic_params(&s.generic_params);
        self.check_where_clause(&s.where_clause);
        match &s.kind {
            StructKind::Named(fields) => {
                for f in fields {
                    self.check_attrs(&f.attrs, AttrTarget::Other);
                    self.check_ty(&f.ty, TyPos::StructOrEnumField);
                }
            }
            StructKind::Tuple(fields) => {
                for f in fields {
                    self.check_attrs(&f.attrs, AttrTarget::Other);
                    self.check_ty(&f.ty, TyPos::StructOrEnumField);
                }
            }
            StructKind::Unit => {}
        }
        self.pop_scope();
    }

    fn check_enum(&mut self, e: &EnumDef) {
        self.check_attrs(&e.attrs, AttrTarget::StructOrEnum);
        self.push_scope();
        self.check_generic_params(&e.generic_params);
        self.check_where_clause(&e.where_clause);
        for v in &e.variants {
            self.check_attrs(&v.attrs, AttrTarget::Other);
            match &v.kind {
                StructKind::Named(fields) => {
                    for f in fields {
                        self.check_attrs(&f.attrs, AttrTarget::Other);
                        self.check_ty(&f.ty, TyPos::StructOrEnumField);
                    }
                }
                StructKind::Tuple(fields) => {
                    for f in fields {
                        self.check_attrs(&f.attrs, AttrTarget::Other);
                        self.check_ty(&f.ty, TyPos::StructOrEnumField);
                    }
                }
                StructKind::Unit => {}
            }
            if let Some(disc) = &v.discriminant {
                self.check_expr(disc);
            }
        }
        self.pop_scope();
    }

    fn check_impl(&mut self, imp: &ImplBlock) {
        self.check_attrs(&imp.attrs, AttrTarget::Other);
        if imp.is_unsafe {
            self.emit(
                "T0001",
                "`unsafe impl` blocks are forbidden in Tine",
                imp.span,
                "remove `unsafe` from the `impl` block",
            );
        }
        if imp.is_negative {
            self.emit(
                "T0014",
                "negative trait impls (`impl !Trait`) are forbidden in Tine",
                imp.span,
                "remove negative `impl` declarations",
            );
        }
        if imp.is_default {
            self.emit(
                "T0014",
                "specialization (`default impl`) is forbidden in Tine",
                imp.span,
                "remove the `default` modifier",
            );
        }
        self.push_scope();
        self.check_generic_params(&imp.generic_params);
        if let Some(tp) = &imp.trait_path {
            self.check_path(tp, false, TyPos::Other);
        }
        self.check_ty(&imp.self_ty, TyPos::Other);
        self.check_where_clause(&imp.where_clause);
        for item in &imp.items {
            self.check_item(item, false);
        }
        self.pop_scope();
    }

    fn check_trait(&mut self, tr: &TraitDef) {
        self.check_attrs(&tr.attrs, AttrTarget::Other);
        if tr.is_unsafe {
            self.emit(
                "T0001",
                format!("`unsafe trait {}` is forbidden in Tine", tr.name),
                tr.span,
                "remove `unsafe` from the trait declaration",
            );
        }
        if tr.is_auto {
            self.emit(
                "T0014",
                format!("`auto trait {}` is forbidden in Tine", tr.name),
                tr.span,
                "declare a regular `trait` without `auto`",
            );
        }
        self.push_scope();
        self.check_generic_params(&tr.generic_params);
        for b in &tr.supertraits {
            self.check_type_bound(b);
        }
        self.check_where_clause(&tr.where_clause);
        for item in &tr.items {
            self.check_item(item, true);
        }
        self.pop_scope();
    }

    fn check_mod(&mut self, m: &ModDef) {
        self.check_attrs(&m.attrs, AttrTarget::Other);
        if let Some(items) = &m.items {
            self.mod_path.push(m.name.clone());
            self.push_module_items(items);
            for item in items {
                self.check_item(item, false);
            }
            self.pop_scope();
            self.mod_path.pop();
        } else {
            self.emit(
                "T0014",
                format!(
                    "external file module `mod {};` is forbidden; use inline `mod {} {{ ... }}` or `use lib::<module>`",
                    m.name, m.name
                ),
                m.span,
                "define the module inline with `mod name { ... }` or load a shared module via `lib::<name>`",
            );
        }
    }

    fn check_use(&mut self, u: &UseDecl) {
        self.check_attrs(&u.attrs, AttrTarget::Other);
        for flat in u.tree.flatten() {
            if flat.segments.is_empty() {
                continue;
            }
            let segs: Vec<&str> = flat.segments.iter().map(String::as_str).collect();
            let emitted_t0005 = self.check_forbidden_std_path(&segs, flat.is_glob, flat.span);
            self.check_forbidden_sync_primitives(&segs, flat.span);
            if !emitted_t0005 {
                let root = segs[0];
                let allowed_use_root = matches!(
                    root,
                    "tine_std" | "core" | "std" | "crate" | "self" | "super" | "lib"
                ) || self.is_known_root(root);
                if !allowed_use_root {
                    let help = external_crate_help(
                        root,
                        "only `tine_std`, allowed `core`/`std` items, `crate`, `self`, `super`, `lib`, and local items are permitted",
                    );
                    self.emit(
                        "T0010",
                        format!("external crate or unknown path `{}` is forbidden in Tine", segs.join("::")),
                        flat.span,
                        help,
                    );
                }
            }
        }
    }

    fn check_generic_params(&mut self, params: &[GenericParam]) {
        for p in params {
            match p {
                GenericParam::Type(tp) => {
                    self.check_attrs(&tp.attrs, AttrTarget::Other);
                    self.insert_name(&tp.name);
                    for b in &tp.bounds {
                        self.check_type_bound(b);
                    }
                    if let Some(def) = &tp.default {
                        self.check_ty(def, TyPos::Other);
                    }
                }
                GenericParam::Lifetime(lp) => {
                    self.check_attrs(&lp.attrs, AttrTarget::Other);
                    let display_name = lp.name.trim_start_matches('\'');
                    self.emit(
                        "T0002",
                        format!("explicit lifetime parameter `'{display_name}` is forbidden in Tine"),
                        lp.span,
                        "remove explicit lifetime parameters; Tine uses owned types and inferred `&self` borrows",
                    );
                }
                GenericParam::Const(cp) => {
                    self.check_attrs(&cp.attrs, AttrTarget::Other);
                    self.emit(
                        "T0012",
                        format!("const generic parameter `const {}` is forbidden in Tine", cp.name),
                        cp.span,
                        "use `Vec<T>` or pass runtime parameters instead of const generics",
                    );
                }
            }
        }
    }

    fn check_where_clause(&mut self, preds: &[WherePred]) {
        for pred in preds {
            if !pred.for_lifetimes.is_empty() {
                self.emit(
                    "T0002",
                    "higher-ranked lifetime binder `for<...>` is forbidden in Tine",
                    pred.span,
                    "remove `for<'...>` lifetime binders",
                );
            }
            match &pred.kind {
                WherePredKind::Type { ty, bounds } => {
                    self.check_ty(ty, TyPos::Other);
                    for b in bounds {
                        self.check_type_bound(b);
                    }
                }
                WherePredKind::Lifetime { lifetime, .. } => {
                    let display_name = lifetime.trim_start_matches('\'');
                    self.emit(
                        "T0002",
                        format!("lifetime bound `'{display_name}` in `where` clause is forbidden in Tine"),
                        pred.span,
                        "remove lifetime predicates from `where` clauses",
                    );
                }
            }
        }
    }

    fn check_type_bound(&mut self, bound: &TypeBound) {
        match bound {
            TypeBound::Trait {
                is_maybe,
                for_lifetimes,
                path,
                span,
            } => {
                if !for_lifetimes.is_empty() {
                    self.emit(
                        "T0002",
                        "higher-ranked lifetime binder `for<...>` is forbidden in Tine",
                        *span,
                        "remove `for<'...>` lifetime binders",
                    );
                }
                if *is_maybe {
                    self.emit(
                        "T0015",
                        "`?Trait` bounds (such as `?Sized`) are not supported in Tine",
                        *span,
                        "use concrete sized types or `Box<dyn Trait>`",
                    );
                }
                self.check_path(path, false, TyPos::Other);
            }
            TypeBound::Lifetime { name, span } => {
                let display_name = name.trim_start_matches('\'');
                self.emit(
                    "T0002",
                    format!("lifetime bound `'{display_name}` is forbidden in Tine"),
                    *span,
                    "remove explicit lifetime bounds",
                );
            }
            TypeBound::Use { span, .. } => {
                self.emit(
                    "T0015",
                    "`use<...>` precise capturing bounds are forbidden in Tine",
                    *span,
                    "remove `use<...>` bounds",
                );
            }
            TypeBound::Error(_) => {}
        }
    }

    fn check_ty(&mut self, ty: &Ty, pos: TyPos) {
        self.check_ty_inner(ty, pos, false);
    }

    fn check_ty_inner(&mut self, ty: &Ty, pos: TyPos, in_dyn_ptr: bool) {
        match ty {
            Ty::Path(p) => self.check_path(p, false, pos),
            Ty::Ref {
                lifetime,
                inner,
                span,
                ..
            } => {
                if let Some(lt) = lifetime {
                    let display_name = lt.trim_start_matches('\'');
                    self.emit(
                        "T0002",
                        format!("explicit reference lifetime `'{display_name}` is forbidden in Tine"),
                        *span,
                        "write `&T` or `&mut T` without explicit lifetimes",
                    );
                }
                if pos == TyPos::StructOrEnumField {
                    self.emit(
                        "T0003",
                        "references inside struct or enum definitions are forbidden in Tine",
                        *span,
                        "use owned types like `String` or `Vec<T>` in structs and enums",
                    );
                }
                self.check_ty_inner(inner, pos, true);
            }
            Ty::RawPtr { span, .. } => {
                self.emit(
                    "T0004",
                    "raw pointer types (`*const T`, `*mut T`) are forbidden in Tine",
                    *span,
                    "use safe references (`&T`, `&mut T`), `Box<T>`, or slice indices",
                );
            }
            Ty::Tuple { elems, .. } => {
                for e in elems {
                    self.check_ty(
                        e,
                        match pos {
                            TyPos::StructOrEnumField => TyPos::StructOrEnumField,
                            _ => TyPos::Other,
                        },
                    );
                }
            }
            Ty::Slice { inner, .. } => {
                self.check_ty(
                    inner,
                    match pos {
                        TyPos::StructOrEnumField => TyPos::StructOrEnumField,
                        _ => TyPos::Other,
                    },
                );
            }
            Ty::Array { inner, len, .. } => {
                self.check_ty(
                    inner,
                    match pos {
                        TyPos::StructOrEnumField => TyPos::StructOrEnumField,
                        _ => TyPos::Other,
                    },
                );
                if let Some(len_expr) = len {
                    self.check_expr(len_expr);
                }
            }
            Ty::ImplTrait { bounds, span } => {
                match pos {
                    TyPos::FnReturn {
                        is_pub: false,
                        in_trait: false,
                    } => {
                        if !is_allowed_iterator_impl_trait(bounds) {
                            self.emit(
                                "T0012",
                                "return-position `impl Trait` is only allowed for `impl Iterator<Item = T>` on private functions",
                                *span,
                                "return `impl Iterator<Item = T>` on a private `fn`, or return a concrete type",
                            );
                        }
                    }
                    TyPos::FnReturn { .. } => {
                        self.emit(
                            "T0012",
                            "`impl Trait` in `pub` or trait return position is forbidden in Tine",
                            *span,
                            "return a concrete type (e.g. `Vec<T>`), or move `impl Iterator<Item = T>` to a private helper `fn`",
                        );
                    }
                    TyPos::FnParam => {
                        // Allowed in fn parameter position as sugar, check inner bounds
                    }
                    TyPos::StructOrEnumField | TyPos::Other => {
                        self.emit(
                            "T0012",
                            "`impl Trait` is not allowed in this type position",
                            *span,
                            "use a concrete type or `Box<dyn Trait>`",
                        );
                    }
                }
                for b in bounds {
                    self.check_type_bound(b);
                }
            }
            Ty::DynTrait { bounds, span } => {
                if !in_dyn_ptr {
                    self.emit(
                        "T0109",
                        "unsized `dyn` trait objects cannot be used by value without `Box<dyn ...>` or `&dyn ...`",
                        *span,
                        "wrap the trait object in `Box<dyn ...>` or `&dyn ...`",
                    );
                }
                for b in bounds {
                    if matches!(b, TypeBound::Lifetime { name, .. } if matches!(name.as_str(), "static" | "'static"))
                    {
                        continue;
                    }
                    self.check_type_bound(b);
                }
            }
            Ty::FnPtr {
                is_unsafe,
                is_async,
                is_const,
                abi,
                params,
                is_variadic,
                ret,
                span,
            } => {
                if *is_unsafe {
                    self.emit(
                        "T0001",
                        "`unsafe fn(...)` pointer types are forbidden in Tine",
                        *span,
                        "remove `unsafe` from the function pointer type",
                    );
                }
                if abi.is_some() {
                    self.emit(
                        "T0007",
                        "`extern fn(...)` pointer types are forbidden in Tine",
                        *span,
                        "remove `extern` from the function pointer type",
                    );
                }
                if *is_async {
                    self.emit(
                        "T0011",
                        "`async fn(...)` pointer types are forbidden in Tine",
                        *span,
                        "call `async fn` directly and `.await` the result",
                    );
                }
                if *is_const || *is_variadic {
                    self.emit(
                        "T0014",
                        "`const` or variadic function pointer types are forbidden in Tine",
                        *span,
                        "use a standard `fn(Args) -> Ret` type",
                    );
                }
                for p in params {
                    self.check_ty(p, TyPos::Other);
                }
                if let Some(r) = ret {
                    if ty_contains_direct_ref(r) {
                        self.emit(
                            "T0013",
                            "function pointer types returning references are forbidden in Tine",
                            r.span(),
                            "return an owned value instead of a reference",
                        );
                    }
                    self.check_ty(r, TyPos::Other);
                }
            }
            Ty::For {
                lifetimes,
                inner,
                span,
            } => {
                if !lifetimes.is_empty() {
                    self.emit(
                        "T0002",
                        "higher-ranked `for<'a>` types are forbidden in Tine",
                        *span,
                        "remove `for<'...>` lifetime binders",
                    );
                }
                self.check_ty(inner, pos);
            }
            Ty::Paren { inner, .. } => self.check_ty_inner(inner, pos, in_dyn_ptr),
            Ty::MacroCall(mc) => self.check_macro_call(mc),
            Ty::Unsupported { kind, span, .. } => {
                self.emit(
                    "T0014",
                    format!("unsupported type syntax `{kind}` is forbidden in Tine"),
                    *span,
                    "use standard Tine types",
                );
            }
            Ty::Infer(_) | Ty::Never(_) | Ty::Unit(_) | Ty::Error(_) => {}
        }
    }

    fn check_path(&mut self, path: &Path, is_expr_value_path: bool, pos: TyPos) {
        let nested_pos = match pos {
            TyPos::StructOrEnumField => TyPos::StructOrEnumField,
            _ => TyPos::Other,
        };
        if let Some(qs) = &path.qualified_self {
            self.check_ty(&qs.ty, nested_pos);
            if let Some(tr) = &qs.as_trait {
                self.check_path(tr, false, TyPos::Other);
            }
        }

        let segs: Vec<&str> = path.segments.iter().map(|s| s.ident.as_str()).collect();
        let expanded_storage: Option<Vec<String>> = if !path.leading_colon
            && path.qualified_self.is_none()
            && let Some(first) = segs.first()
            && let Some(target) = self.resolve_use_alias(first)
        {
            let mut full = target.to_vec();
            full.extend(segs[1..].iter().map(|s| (*s).to_string()));
            Some(full)
        } else {
            None
        };
        let check_segs: Vec<&str> = match &expanded_storage {
            Some(full) => full.iter().map(String::as_str).collect(),
            None => segs.clone(),
        };
        let emitted_t0005 = self.check_forbidden_std_path(&check_segs, false, path.span);
        self.check_forbidden_sync_primitives(&check_segs, path.span);

        if !emitted_t0005 && path.qualified_self.is_none() && (segs.len() >= 2 || path.leading_colon)
            && let Some(&root) = segs.first()
        {
            let allowed = if path.leading_colon {
                matches!(root, "tine_std" | "core" | "std" | "lib")
            } else {
                matches!(
                    root,
                    "tine_std" | "core" | "std" | "crate" | "self" | "super" | "lib" | "Self"
                ) || self.is_known_root(root)
            };
            if !allowed {
                let _ = is_expr_value_path;
                let help = external_crate_help(
                    root,
                    "use `tine_std`, allowed `core`/`std` types, `crate`/`self`/`super`, `lib::<module>`, or local definitions",
                );
                self.emit(
                    "T0010",
                    format!(
                        "external crate or unknown path `{}` is forbidden in Tine",
                        path.joined_names()
                    ),
                    path.span,
                    help,
                );
            }
        }

        let seg_count = path.segments.len();
        for (seg_idx, seg) in path.segments.iter().enumerate() {
            let prefix_is_box = matches!(
                &segs[..=seg_idx],
                ["Box"] | ["std", "boxed", "Box"] | ["alloc", "boxed", "Box"]
            );
            let allow_dyn_in_arg = prefix_is_box
                && ((!is_expr_value_path && seg_idx + 1 == seg_count)
                    || (is_expr_value_path
                        && seg_idx + 2 == seg_count
                        && segs[seg_idx + 1] == "new"));
            if let Some(args) = &seg.args {
                match args {
                    PathArgs::AngleBracketed { args, .. } => {
                        for arg in args {
                            match arg {
                                GenericArg::Type(t) => {
                                    self.check_ty_inner(t, nested_pos, allow_dyn_in_arg);
                                }
                                GenericArg::Lifetime { name, span } => {
                                    let allow_fmt_anon = matches!(name.as_str(), "_" | "'_")
                                        && path
                                            .segments
                                            .last()
                                            .is_some_and(|s| s.ident == "Formatter");
                                    if !allow_fmt_anon {
                                        let display_name = name.trim_start_matches('\'');
                                        self.emit(
                                            "T0002",
                                            format!(
                                                "explicit lifetime argument `'{display_name}` is forbidden in Tine"
                                            ),
                                            *span,
                                            "remove explicit lifetime arguments",
                                        );
                                    }
                                }
                                GenericArg::Const { expr, span } => {
                                    self.emit(
                                        "T0012",
                                        "const generic arguments are forbidden in Tine",
                                        *span,
                                        "use `Vec<T>` or dynamic parameters instead of const generics",
                                    );
                                    self.check_expr(expr);
                                }
                                GenericArg::AssocType { ty, bounds, .. } => {
                                    if let Some(t) = ty {
                                        self.check_ty(t, nested_pos);
                                    }
                                    for b in bounds {
                                        self.check_type_bound(b);
                                    }
                                }
                            }
                        }
                    }
                    PathArgs::Parenthesized { inputs, output, .. } => {
                        for inp in inputs {
                            self.check_ty(inp, TyPos::Other);
                        }
                        if let Some(out) = output {
                            self.check_ty(out, TyPos::Other);
                        }
                    }
                }
            }
        }
    }

    fn check_forbidden_sync_primitives(&mut self, segs: &[&str], span: Span) {
        for &seg in segs {
            if FORBIDDEN_SYNC_CONCURRENCY_TYPES.contains(&seg) {
                self.emit(
                    "T0006",
                    format!(
                        "thread or atomic synchronization primitive (`{seg}`) is forbidden in Tine"
                    ),
                    span,
                    "Tine runs single-threaded; use `Rc`, `Weak`, `RefCell`, `Cell`, owned values, or `cx.agents` message passing instead",
                );
                break;
            }
        }
    }

    fn check_forbidden_std_path(&mut self, segs: &[&str], is_glob: bool, span: Span) -> bool {
        if segs.is_empty() {
            return false;
        }
        let root = segs[0];
        let has_repo = self.profile.has(CapProfile::REPO);
        if root == "tine_std" {
            if let Some(&sub) = segs.get(1) {
                if sub == "fs" {
                    let help = if has_repo {
                        "replace `tine_std::fs` with `cx.repo.read_to_string(path).await?` (read-only) or `cx.work.write(path, contents).await?` (scratch writes)"
                    } else {
                        "replace `tine_std::fs` with `cx.vc.repo(...).at(...).read(path).await?` (Wot) or `cx.work.write(path, contents).await?`"
                    };
                    self.emit(
                        "T0005",
                        "`tine_std::fs` is forbidden in Tine (no ambient filesystem I/O)",
                        span,
                        help,
                    );
                    return true;
                }
                if sub == "host" {
                    let help = if has_repo {
                        "use `cx` capability handles (`cx.repo`, `cx.work`, `cx.agents`, etc.)"
                    } else {
                        "use `cx` capability handles (`cx.vc`, `cx.work`, `cx.agents`, etc.)"
                    };
                    self.emit(
                        "T0005",
                        "`tine_std::host` is host-internal and forbidden in Tine guest code",
                        span,
                        help,
                    );
                    return true;
                }
            }
            return false;
        }

        if root != "std" && root != "core" {
            return false;
        }

        let Some(&sub) = segs.get(1) else {
            return false;
        };

        let help = match sub {
            "fs" => Some(if has_repo {
                "replace `std::fs` with `cx.repo.read_to_string(path).await?` (read-only) or `cx.work.write(path, contents).await?` (scratch writes)"
            } else {
                "replace `std::fs` with `cx.vc.repo(...).at(...).read(...).await?` (Wot) or `cx.work.write(path, contents).await?` (or pass `--profile local --repo <dir>` for `cx.repo`)"
            }),
            "env" => Some(if has_repo {
                "ambient environment access is forbidden; pass inputs through `cx.repo` files or task prompts"
            } else {
                "ambient environment access is forbidden; pass inputs through `cx.vc` files or task prompts"
            }),
            "time" => Some("use `cx.clock.now().await` for deterministic recorded timestamps instead of `std::time`"),
            "net" => Some("direct network access is forbidden; use `cx.agents` or `cx.exec` capabilities"),
            "process" => Some("use `cx.exec.run(command, opts).await` instead of `std::process`"),
            "thread" => Some("use `cx.agents.spawn` with `join_all`/`join_any` instead of `std::thread`"),
            "sync" => Some("use owned values, `Rc`/`RefCell`, or `cx.agents` coordination instead of `std::sync`"),
            "rc" if segs.get(2).is_some_and(|s| !matches!(*s, "Rc" | "Weak")) => {
                Some("only `Rc` and `Weak` are allowed in `std::rc`")
            }
            "cell"
                if segs.get(2).is_some_and(|s| {
                    !matches!(
                        *s,
                        "RefCell" | "Cell" | "Ref" | "RefMut" | "BorrowError" | "BorrowMutError" | "UnsafeCell"
                    )
                }) =>
            {
                Some("only `RefCell`, `Cell`, `Ref`, `RefMut`, `BorrowError`, and `BorrowMutError` are allowed in `std::cell`")
            }
            "ptr" => Some("raw pointers in `ptr` are forbidden; use safe references, slices, or `Box<T>`"),
            "mem"
                if segs.get(2).is_some_and(|s| {
                    matches!(
                        *s,
                        "size_of_val_raw"
                            | "transmute"
                            | "transmute_copy"
                            | "zeroed"
                            | "uninitialized"
                            | "forget"
                    )
                }) =>
            {
                Some("low-level `std::mem` functions are forbidden in Tine; use `std::mem::drop` and safe Rust types")
            }
            "io" => Some(if has_repo {
                "use `cx.repo`/`cx.work` for file I/O or `println!`/`format!` for text"
            } else {
                "use `cx.vc`/`cx.work` for file I/O or `println!`/`format!` for text"
            }),
            "future"
                if segs.get(2).is_some_and(|s| !matches!(*s, "Future" | "IntoFuture")) =>
            {
                Some("only `Future` and `IntoFuture` are allowed in `std::future`")
            }
            "os" | "ffi" | "arch" | "alloc" | "task" | "pin" | "hint" | "panic" => {
                Some("low-level runtime modules are forbidden in Tine; use `tine_std::prelude::*` and `cx.*`")
            }
            "collections" => {
                if is_glob && segs.len() == 2 {
                    Some("replace `use std::collections::*;` with `use tine_std::prelude::*;` for deterministic `HashMap`/`HashSet`/`BTreeMap`/`BTreeSet`")
                } else if let Some(&col) = segs.get(2) {
                    match col {
                        "HashMap" | "hash_map" => Some("replace with `use tine_std::prelude::*;` or `use tine_std::collections::HashMap;` for deterministic iteration"),
                        "HashSet" | "hash_set" => Some("replace with `use tine_std::prelude::*;` or `use tine_std::collections::HashSet;` for deterministic iteration"),
                        "VecDeque" | "vec_deque" | "LinkedList" | "linked_list" | "BinaryHeap" | "binary_heap" => {
                            Some("replace with `Vec`, `BTreeMap`, `BTreeSet`, `tine_std::collections::HashMap`, or `tine_std::collections::HashSet` (via `use tine_std::prelude::*;`)")
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(help_msg) = help {
            self.emit(
                "T0005",
                format!("path `{}` is forbidden in Tine", segs.join("::")),
                span,
                help_msg,
            );
            true
        } else {
            false
        }
    }

    fn check_block(&mut self, block: &Block) {
        self.check_attrs(&block.attrs, AttrTarget::Other);
        if block.is_unsafe {
            self.emit(
                "T0001",
                "`unsafe` blocks are forbidden in Tine",
                block.span,
                "remove the `unsafe` block and write safe Rust",
            );
        }
        let prev_async = self.in_async_ctx;
        if block.is_async {
            self.in_async_ctx = true;
        }
        if block.is_gen_block {
            self.emit(
                "T0011",
                "`gen` blocks are forbidden in Tine",
                block.span,
                "construct a `Vec` or iterator pipeline instead of `gen { ... }`",
            );
        }
        if block.is_try || block.is_const {
            self.emit(
                "T0014",
                "`try` and inline `const` blocks are forbidden in Tine",
                block.span,
                "use a regular block with `?` inside a `Result`-returning function or `const` item",
            );
        }

        self.push_scope();
        collect_inline_mod_exports(
            &block
                .stmts
                .iter()
                .filter_map(|s| match s {
                    Stmt::Item(it) => Some((**it).clone()),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            &self.mod_path,
            &mut self.inline_mod_exports,
        );
        for stmt in &block.stmts {
            if let Stmt::Item(it) = stmt {
                self.register_item_name(it);
            }
        }

        for stmt in &block.stmts {
            match stmt {
                Stmt::Let(ls) => {
                    self.check_attrs(&ls.attrs, AttrTarget::Other);
                    self.check_pat(&ls.pat);
                    if let Some(ty) = &ls.ty {
                        self.check_ty(ty, TyPos::Other);
                    }
                    if let Some(init) = &ls.init {
                        self.check_expr(init);
                    }
                    if let Some(eb) = &ls.else_branch {
                        self.check_block(eb);
                    }
                }
                Stmt::Expr(e, _) => self.check_expr(e),
                Stmt::Item(it) => self.check_item(it, false),
                Stmt::Empty => {}
            }
        }
        if let Some(tail) = &block.tail_expr {
            self.check_expr(tail);
        }
        self.pop_scope();
        self.in_async_ctx = prev_async;
    }

    fn check_expr(&mut self, expr: &Expr) {
        match expr {
            Expr::Lit(lit) => {
                if let Lit::CStr { span, .. } = lit {
                    self.emit(
                        "T0014",
                        "C-string literals (`c\"...\"`) are forbidden in Tine",
                        *span,
                        "use regular `&str` or byte-string `b\"...\"` literals",
                    );
                }
            }
            Expr::Path(p) => self.check_path(p, true, TyPos::Other),
            Expr::Call { callee, args, .. } => {
                self.check_expr(callee);
                for a in args {
                    self.check_expr(a);
                }
            }
            Expr::MethodCall {
                receiver,
                turbofish,
                args,
                ..
            } => {
                self.check_expr(receiver);
                for ga in turbofish {
                    match ga {
                        GenericArg::Type(t) => self.check_ty(t, TyPos::Other),
                        GenericArg::Lifetime { name, span } => {
                            let display_name = name.trim_start_matches('\'');
                            self.emit(
                                "T0002",
                                format!("explicit lifetime `'{display_name}` in turbofish is forbidden in Tine"),
                                *span,
                                "remove explicit lifetime arguments",
                            );
                        }
                        GenericArg::Const { expr, span } => {
                            self.emit(
                                "T0012",
                                "const generic turbofish arguments are forbidden in Tine",
                                *span,
                                "remove const generic arguments",
                            );
                            self.check_expr(expr);
                        }
                        GenericArg::AssocType { ty, bounds, .. } => {
                            if let Some(t) = ty {
                                self.check_ty(t, TyPos::Other);
                            }
                            for b in bounds {
                                self.check_type_bound(b);
                            }
                        }
                    }
                }
                for a in args {
                    self.check_expr(a);
                }
            }
            Expr::Field { base, .. } => self.check_expr(base),
            Expr::Index { base, index, .. } => {
                self.check_expr(base);
                self.check_expr(index);
            }
            Expr::Tuple { elems, .. } => {
                for e in elems {
                    self.check_expr(e);
                }
            }
            Expr::Array { kind, .. } => match kind {
                ArrayKind::List(elems) => {
                    for e in elems {
                        self.check_expr(e);
                    }
                }
                ArrayKind::Repeat { value, count } => {
                    self.check_expr(value);
                    self.check_expr(count);
                }
            },
            Expr::StructLit {
                path, fields, rest, ..
            } => {
                self.check_path(path, false, TyPos::Other);
                for f in fields {
                    self.check_attrs(&f.attrs, AttrTarget::Other);
                    self.check_expr(&f.value);
                }
                if let Some(r) = rest {
                    self.check_expr(r);
                }
            }
            Expr::Unary { expr, .. }
            | Expr::Reference { expr, .. }
            | Expr::Try { expr, .. }
            | Expr::Paren { expr, .. } => self.check_expr(expr),
            Expr::RawRef { expr, span, .. } => {
                self.emit(
                    "T0004",
                    "raw pointer borrow (`&raw const` / `&raw mut`) is forbidden in Tine",
                    *span,
                    "use safe `&expr` or `&mut expr` references",
                );
                self.check_expr(expr);
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.check_expr(lhs);
                self.check_expr(rhs);
            }
            Expr::Cast { expr, ty, .. } => {
                self.check_expr(expr);
                self.check_ty(ty, TyPos::Other);
            }
            Expr::Await { expr, span } => {
                if !self.in_async_ctx {
                    self.emit(
                        "T0011",
                        "`.await` can only be used inside an `async` function, block, or closure",
                        *span,
                        "mark the enclosing function `async fn` or wrap in an `async` block/closure",
                    );
                }
                self.check_expr(expr);
            }
            Expr::Block(b) => self.check_block(b),
            Expr::If {
                cond,
                then_branch,
                else_branch,
                ..
            } => {
                self.check_expr(cond);
                self.check_block(then_branch);
                if let Some(eb) = else_branch {
                    self.check_expr(eb);
                }
            }
            Expr::Let { pat, expr, .. } => {
                self.check_pat(pat);
                self.check_expr(expr);
            }
            Expr::Match { expr, arms, .. } => {
                self.check_expr(expr);
                for arm in arms {
                    self.check_attrs(&arm.attrs, AttrTarget::Other);
                    self.check_pat(&arm.pat);
                    if let Some(g) = &arm.guard {
                        self.check_expr(g);
                    }
                    self.check_expr(&arm.body);
                }
            }
            Expr::Loop { body, .. } => self.check_block(body),
            Expr::While { cond, body, .. } => {
                self.check_expr(cond);
                self.check_block(body);
            }
            Expr::For { pat, iter, body, .. } => {
                self.check_pat(pat);
                self.check_expr(iter);
                self.check_block(body);
            }
            Expr::Break { value, .. } => {
                if let Some(v) = value {
                    self.check_expr(v);
                }
            }
            Expr::Return { value, .. } => {
                if let Some(v) = value {
                    self.check_expr(v);
                }
            }
            Expr::Closure {
                is_async,
                is_const,
                is_gen_closure,
                params,
                ret_ty,
                body,
                span,
                ..
            } => {
                if *is_gen_closure {
                    self.emit(
                        "T0011",
                        "`gen` closures are forbidden in Tine",
                        *span,
                        "use an iterator adapter or synchronous closure instead",
                    );
                }
                if *is_const {
                    self.emit(
                        "T0014",
                        "`const` closures are forbidden in Tine",
                        *span,
                        "remove the `const` modifier from the closure",
                    );
                }
                for p in params {
                    self.check_attrs(&p.attrs, AttrTarget::Other);
                    self.check_pat(&p.pat);
                    if let Some(ty) = &p.ty {
                        self.check_ty(ty, TyPos::Other);
                    }
                }
                if let Some(rt) = ret_ty {
                    if ty_contains_direct_ref(rt) {
                        self.emit(
                            "T0013",
                            "closures returning references are forbidden in Tine",
                            rt.span(),
                            "return an owned value instead of a reference",
                        );
                    }
                    self.check_ty(rt, TyPos::Other);
                }
                let prev_async = self.in_async_ctx;
                self.in_async_ctx = *is_async;
                self.check_expr(body);
                self.in_async_ctx = prev_async;
            }
            Expr::Range { start, end, .. } => {
                if let Some(s) = start {
                    self.check_expr(s);
                }
                if let Some(e) = end {
                    self.check_expr(e);
                }
            }
            Expr::MacroCall(mc) => self.check_macro_call(mc),
            Expr::Unsupported { kind, span, .. } => {
                self.emit(
                    "T0014",
                    format!("unsupported expression `{kind}` is forbidden in Tine"),
                    *span,
                    "use standard safe Rust expressions supported by Tine",
                );
            }
            Expr::Continue { .. } | Expr::Underscore(_) | Expr::Error(_) => {}
        }
    }

    fn check_macro_call(&mut self, mc: &MacroCall) {
        self.check_attrs(&mc.attrs, AttrTarget::Other);
        let Some(name) = allowed_macro_name(&mc.path) else {
            let root = mc
                .path
                .segments
                .first()
                .map(|s| s.ident.as_str())
                .unwrap_or("");
            let help = external_crate_help(
                root,
                "only the 15 built-in macros (`println!`, `eprintln!`, `print!`, `format!`, `write!`, `writeln!`, `vec!`, `assert!`, `assert_eq!`, `assert_ne!`, `assert_matches!`, `matches!`, `panic!`, `unreachable!`, `todo!`) are allowed",
            );
            self.emit(
                "T0008",
                format!(
                    "unknown or qualified macro `{}!` is forbidden in Tine",
                    mc.path.joined_names()
                ),
                mc.span,
                help,
            );
            return;
        };
        if !ALLOWED_MACROS.contains(&name) {
            let help = match name {
                "anyhow" | "bail" | "ensure" => external_crate_help("anyhow", ""),
                "json" => external_crate_help("serde_json", ""),
                _ => "only `println!`, `eprintln!`, `print!`, `format!`, `write!`, `writeln!`, `vec!`, `assert!`, `assert_eq!`, `assert_ne!`, `assert_matches!`, `matches!`, `panic!`, `unreachable!`, and `todo!` are allowed",
            };
            self.emit(
                "T0008",
                format!("macro `{name}!` is forbidden in Tine"),
                mc.span,
                help,
            );
            return;
        }
        match &mc.args {
            MacroArgs::Exprs(exprs) => {
                for e in exprs {
                    self.check_expr(e);
                }
            }
            MacroArgs::Repeat { value, count } => {
                self.check_expr(value);
                self.check_expr(count);
            }
            MacroArgs::Matches { expr, pat, guard } => {
                self.check_expr(expr);
                self.check_pat(pat);
                if let Some(g) = guard {
                    self.check_expr(g);
                }
            }
            MacroArgs::Format {
                writer,
                template_expr,
                args,
                ..
            } => {
                if let Some(w) = writer {
                    self.check_expr(w);
                }
                if let Some(te) = template_expr {
                    self.check_expr(te);
                }
                for a in args {
                    self.check_expr(&a.value);
                }
            }
            MacroArgs::Assert {
                cond,
                template_expr,
                args,
                ..
            } => {
                self.check_expr(cond);
                if let Some(te) = template_expr {
                    self.check_expr(te);
                }
                for a in args {
                    self.check_expr(&a.value);
                }
            }
            MacroArgs::AssertEq {
                left,
                right,
                template_expr,
                args,
                ..
            } => {
                self.check_expr(left);
                self.check_expr(right);
                if let Some(te) = template_expr {
                    self.check_expr(te);
                }
                for a in args {
                    self.check_expr(&a.value);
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
                self.check_expr(expr);
                self.check_pat(pat);
                if let Some(g) = guard {
                    self.check_expr(g);
                }
                if let Some(te) = template_expr {
                    self.check_expr(te);
                }
                for a in args {
                    self.check_expr(&a.value);
                }
            }
            MacroArgs::Raw(_) => {}
        }
    }

    fn check_pat(&mut self, pat: &Pat) {
        match pat {
            Pat::Ident { subpat, .. } => {
                if let Some(sp) = subpat {
                    self.check_pat(sp);
                }
            }
            Pat::Tuple { elems, .. } | Pat::Slice { elems, .. } | Pat::Or { pats: elems, .. } => {
                for p in elems {
                    self.check_pat(p);
                }
            }
            Pat::Struct { path, fields, .. } => {
                self.check_path(path, false, TyPos::Other);
                for f in fields {
                    self.check_attrs(&f.attrs, AttrTarget::Other);
                    self.check_pat(&f.pat);
                }
            }
            Pat::TupleStruct { path, elems, .. } => {
                self.check_path(path, false, TyPos::Other);
                for p in elems {
                    self.check_pat(p);
                }
            }
            Pat::Path { path, .. } => self.check_path(path, false, TyPos::Other),
            Pat::Range { start, end, .. } => {
                if let Some(s) = start {
                    self.check_pat(s);
                }
                if let Some(e) = end {
                    self.check_pat(e);
                }
            }
            Pat::Ref { pat, .. } | Pat::Paren { pat, .. } => self.check_pat(pat),
            Pat::MacroCall(mc) => self.check_macro_call(mc),
            Pat::Unsupported { kind, span, .. } => {
                self.emit(
                    "T0014",
                    format!("unsupported pattern `{kind}` is forbidden in Tine"),
                    *span,
                    "use standard destructuring patterns",
                );
            }
            Pat::Wildcard(_) | Pat::Lit { .. } | Pat::Rest(_) | Pat::Error(_) => {}
        }
    }
}

fn ty_contains_direct_ref(ty: &Ty) -> bool {
    match ty {
        Ty::Ref { .. } => true,
        Ty::Paren { inner, .. } | Ty::Slice { inner, .. } | Ty::Array { inner, .. } => {
            ty_contains_direct_ref(inner)
        }
        Ty::Tuple { elems, .. } => elems.iter().any(ty_contains_direct_ref),
        Ty::Path(p) => p.segments.iter().any(|s| match &s.args {
            Some(PathArgs::AngleBracketed { args, .. }) => args.iter().any(|a| match a {
                GenericArg::Type(t) => ty_contains_direct_ref(t),
                GenericArg::AssocType { ty: Some(t), .. } => ty_contains_direct_ref(t),
                _ => false,
            }),
            _ => false,
        }),
        Ty::ImplTrait { .. } => false,
        _ => false,
    }
}

fn is_allowed_iterator_impl_trait(bounds: &[TypeBound]) -> bool {
    let mut saw_iterator = false;
    for b in bounds {
        match b {
            TypeBound::Trait {
                is_maybe: false,
                for_lifetimes,
                path,
                ..
            } if for_lifetimes.is_empty() => {
                let names = path.joined_names();
                let is_iter_path = matches!(
                    names.as_str(),
                    "Iterator" | "std::iter::Iterator" | "core::iter::Iterator"
                );
                if !is_iter_path {
                    return false;
                }
                let has_item = path
                    .segments
                    .last()
                    .and_then(|s| s.args.as_ref())
                    .is_some_and(|args| match args {
                        PathArgs::AngleBracketed { args, .. } => args.iter().any(|a| {
                            matches!(
                                a,
                                GenericArg::AssocType {
                                    name,
                                    ty: Some(_),
                                    ..
                                } if name == "Item"
                            )
                        }),
                        _ => false,
                    });
                if !has_item {
                    return false;
                }
                saw_iterator = true;
            }
            _ => return false,
        }
    }
    saw_iterator
}

fn external_crate_help(root: &str, fallback: &'static str) -> &'static str {
    match root {
        "serde" | "serde_json" => {
            "remove `serde`/`serde_json`; use `use tine_std::prelude::*;` with `tine_std::json::{to_json, from_json, parse, to_string, Value}`"
        }
        "anyhow" => {
            "remove `anyhow`; use `use tine_std::prelude::*;` with `tine_std::Result<T>` and `TineError::InvalidInput(...)` / `TineError::Host(...)`"
        }
        "thiserror" => {
            "remove `thiserror`; use `use tine_std::prelude::*;` with `tine_std::Result<T>` (`TineError`) or `impl std::fmt::Display`"
        }
        _ => fallback,
    }
}

fn collect_inline_mod_exports(
    items: &[Item],
    prefix: &[String],
    out: &mut BTreeMap<Vec<String>, BTreeSet<String>>,
) {
    let mut names = BTreeSet::new();
    for item in items {
        match item {
            Item::Struct(s) => {
                names.insert(s.name.clone());
            }
            Item::Enum(e) => {
                names.insert(e.name.clone());
            }
            Item::Trait(t) => {
                names.insert(t.name.clone());
            }
            Item::TypeAlias(ta) => {
                names.insert(ta.name.clone());
            }
            Item::Mod(m) => {
                names.insert(m.name.clone());
                if let Some(sub) = &m.items {
                    let mut child_prefix = prefix.to_vec();
                    child_prefix.push(m.name.clone());
                    collect_inline_mod_exports(sub, &child_prefix, out);
                }
            }
            Item::Use(u) => {
                for flat in u.tree.flatten() {
                    if !flat.is_glob
                        && let Some(name) = flat.alias.clone().or_else(|| flat.segments.last().cloned())
                    {
                        names.insert(name);
                    }
                }
            }
            _ => {}
        }
    }
    out.entry(prefix.to_vec()).or_default().extend(names);
}
