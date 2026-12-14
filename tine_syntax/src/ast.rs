use serde::{Deserialize, Serialize};

use crate::span::Span;

/// Top-level parsed Tine/Rust source file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Program {
    /// Inner file-level attributes (`#![...]`).
    pub attrs: Vec<Attr>,
    /// Top-level items in source order.
    pub items: Vec<Item>,
}

/// Outer (`#[...]`) or inner (`#![...]`) attribute.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Attr {
    pub is_inner: bool,
    pub name: String,
    pub tokens_text: String,
    pub raw_text: String,
    pub span: Span,
}

impl Attr {
    /// If this attribute has parenthesized arguments like `#[derive(Debug, Clone)]`,
    /// splits the top-level comma-separated items inside `(...)`.
    pub fn meta_list_items(&self) -> Option<Vec<String>> {
        let trimmed = self.tokens_text.trim();
        let inner = trimmed.strip_prefix('(')?.strip_suffix(')')?;
        Some(split_top_level_commas(inner))
    }
}

fn split_top_level_commas(input: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut depth_paren = 0usize;
    let mut depth_brack = 0usize;
    let mut depth_brace = 0usize;
    let mut start = 0usize;
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let rest = &bytes[i..];
        if rest.starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if rest.starts_with(b"/*") {
            let mut comment_depth = 1usize;
            i += 2;
            while i < bytes.len() && comment_depth > 0 {
                let c_rest = &bytes[i..];
                if c_rest.starts_with(b"/*") {
                    comment_depth += 1;
                    i += 2;
                } else if c_rest.starts_with(b"*/") {
                    comment_depth -= 1;
                    i += 2;
                } else if let Some(ch) = input[i..].chars().next() {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            continue;
        }
        if let Some((content_start, hashes)) = try_raw_string_start(input, i) {
            i = content_start;
            while i < bytes.len() {
                if bytes[i] == b'"' && (0..hashes).all(|k| bytes.get(i + 1 + k) == Some(&b'#')) {
                    i += 1 + hashes;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'"' {
            i += 1;
            let mut escape = false;
            while i < bytes.len() {
                let Some(ch) = input[i..].chars().next() else {
                    break;
                };
                i += ch.len_utf8();
                if escape {
                    escape = false;
                } else if ch == '\\' {
                    escape = true;
                } else if ch == '"' {
                    break;
                }
            }
            continue;
        }
        if bytes[i] == b'\'' {
            if let Some(len) = try_parse_char_literal(&input[i..]) {
                i += len;
            } else {
                // Lifetime token (e.g. `'a, T`) or malformed quote: advance past `'` only.
                i += 1;
            }
            continue;
        }

        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        match ch {
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            '[' => depth_brack += 1,
            ']' => depth_brack = depth_brack.saturating_sub(1),
            '{' => depth_brace += 1,
            '}' => depth_brace = depth_brace.saturating_sub(1),
            ',' if depth_paren == 0 && depth_brack == 0 && depth_brace == 0 => {
                let piece = input[start..i].trim();
                if !piece.is_empty() {
                    result.push(piece.to_owned());
                }
                start = i + 1;
            }
            _ => {}
        }
        i += ch.len_utf8();
    }
    let tail = input[start..].trim();
    if !tail.is_empty() {
        result.push(tail.to_owned());
    }
    result
}

fn try_raw_string_start(input: &str, idx: usize) -> Option<(usize, usize)> {
    if let Some(prev) = input[..idx].chars().next_back()
        && (prev.is_alphanumeric() || prev == '_')
    {
        return None;
    }
    let rest = &input.as_bytes()[idx..];
    let prefix_len = if rest.starts_with(b"br") || rest.starts_with(b"cr") {
        2
    } else if rest.starts_with(b"r") {
        1
    } else {
        return None;
    };
    let mut hashes = 0usize;
    while rest.get(prefix_len + hashes) == Some(&b'#') {
        hashes += 1;
    }
    if rest.get(prefix_len + hashes) == Some(&b'"') {
        Some((idx + prefix_len + hashes + 1, hashes))
    } else {
        None
    }
}

fn try_parse_char_literal(rest: &str) -> Option<usize> {
    let after_open = rest.strip_prefix('\'')?;
    let mut chars = after_open.char_indices();
    let (_, first) = chars.next()?;
    match first {
        '\'' | '\n' | '\r' => None,
        '\\' => {
            let (_, esc) = chars.next()?;
            match esc {
                '\'' | '"' | '\\' | 'n' | 'r' | 't' | '0' => {}
                'x' => {
                    for _ in 0..2 {
                        let (_, h) = chars.next()?;
                        if !h.is_ascii_hexdigit() {
                            return None;
                        }
                    }
                }
                'u' => {
                    let (_, open_brace) = chars.next()?;
                    if open_brace != '{' {
                        return None;
                    }
                    let mut hex_count = 0usize;
                    let mut closed = false;
                    for (_, c) in chars.by_ref() {
                        if c == '}' {
                            closed = true;
                            break;
                        }
                        if c == '_' {
                            continue;
                        }
                        if !c.is_ascii_hexdigit() {
                            return None;
                        }
                        hex_count += 1;
                        if hex_count > 6 {
                            return None;
                        }
                    }
                    if !closed || hex_count == 0 {
                        return None;
                    }
                }
                _ => return None,
            }
            let (close_idx, close_ch) = chars.next()?;
            (close_ch == '\'').then_some(1 + close_idx + 1)
        }
        _ => {
            let (close_idx, close_ch) = chars.next()?;
            (close_ch == '\'').then_some(1 + close_idx + 1)
        }
    }
}

/// Visibility modifier on an item or struct field.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Visibility {
    Private,
    Public,
    PubCrate,
    PubSuper,
    PubSelf,
    PubIn(String),
}

impl Visibility {
    /// Returns `true` for any `pub` / `pub(...)` visibility.
    #[inline]
    pub fn is_pub(&self) -> bool {
        !matches!(self, Visibility::Private)
    }
}

/// Top-level or nested item declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Item {
    Fn(FnDef),
    Struct(StructDef),
    Enum(EnumDef),
    Impl(ImplBlock),
    Trait(TraitDef),
    Mod(ModDef),
    Use(UseDecl),
    Const(ConstDef),
    Static(StaticDef),
    TypeAlias(TypeAliasDef),
    MacroCall(MacroCall),
    Extern(ExternDef),
    MacroRules(MacroRulesDef),
    Union(UnionDef),
    Unsupported {
        kind: String,
        text: String,
        span: Span,
    },
}

impl Item {
    /// Returns the source span of this item.
    pub fn span(&self) -> Span {
        match self {
            Item::Fn(v) => v.span,
            Item::Struct(v) => v.span,
            Item::Enum(v) => v.span,
            Item::Impl(v) => v.span,
            Item::Trait(v) => v.span,
            Item::Mod(v) => v.span,
            Item::Use(v) => v.span,
            Item::Const(v) => v.span,
            Item::Static(v) => v.span,
            Item::TypeAlias(v) => v.span,
            Item::MacroCall(v) => v.span,
            Item::Extern(v) => v.span(),
            Item::MacroRules(v) => v.span,
            Item::Union(v) => v.span,
            Item::Unsupported { span, .. } => *span,
        }
    }
}

/// Function or method definition / signature.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FnDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub is_async: bool,
    pub is_unsafe: bool,
    pub is_safe: bool,
    pub is_const: bool,
    pub is_default: bool,
    /// True if `gen` modifier is present (Edition 2024 generators, forbidden in Tine).
    pub is_gen_fn: bool,
    /// `Some(abi_str)` when `extern` is present (`""` for bare `extern fn`).
    pub abi: Option<String>,
    pub name: String,
    pub name_span: Span,
    pub generic_params: Vec<GenericParam>,
    pub params: Vec<FnParam>,
    pub ret_ty: Option<Ty>,
    pub where_clause: Vec<WherePred>,
    pub body: Option<Block>,
    pub span: Span,
}

impl FnDef {
    /// Returns the receiver (`self`, `&self`, `&mut self`) if this function has one.
    pub fn receiver(&self) -> Option<&ReceiverParam> {
        match self.params.first() {
            Some(FnParam::Receiver(r)) => Some(r),
            _ => None,
        }
    }
}

/// Function parameter (`self` receiver or typed pattern parameter).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum FnParam {
    Receiver(ReceiverParam),
    Typed(TypedParam),
}

impl FnParam {
    pub fn span(&self) -> Span {
        match self {
            FnParam::Receiver(r) => r.span,
            FnParam::Typed(t) => t.span,
        }
    }

    pub fn is_self(&self) -> bool {
        matches!(self, FnParam::Receiver(_))
    }
}

/// Receiver parameter (`self`, `mut self`, `&self`, `&mut self`, `&'a self`, `self: Box<Self>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReceiverParam {
    pub attrs: Vec<Attr>,
    pub is_ref: bool,
    pub is_mut: bool,
    pub lifetime: Option<String>,
    pub explicit_ty: Option<Ty>,
    pub span: Span,
}

/// Typed parameter (`pat: Ty`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedParam {
    pub attrs: Vec<Attr>,
    pub pat: Pat,
    pub ty: Ty,
    pub is_variadic: bool,
    pub span: Span,
}

/// Struct definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub generic_params: Vec<GenericParam>,
    pub where_clause: Vec<WherePred>,
    pub kind: StructKind,
    pub span: Span,
}

/// Shape of a struct or enum variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum StructKind {
    Named(Vec<FieldDef>),
    Tuple(Vec<TupleFieldDef>),
    Unit,
}

/// Named field in a struct, union, or enum variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FieldDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub ty: Ty,
    pub span: Span,
}

/// Positional field in a tuple struct or tuple enum variant.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TupleFieldDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub ty: Ty,
    pub span: Span,
}

/// Enum definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnumDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub generic_params: Vec<GenericParam>,
    pub where_clause: Vec<WherePred>,
    pub variants: Vec<VariantDef>,
    pub span: Span,
}

/// Enum variant definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VariantDef {
    pub attrs: Vec<Attr>,
    pub name: String,
    pub name_span: Span,
    pub kind: StructKind,
    pub discriminant: Option<Expr>,
    pub span: Span,
}

/// Union definition (forbidden in Tine §2.3, preserved for diagnostics).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UnionDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub generic_params: Vec<GenericParam>,
    pub where_clause: Vec<WherePred>,
    pub fields: Vec<FieldDef>,
    pub span: Span,
}

/// `impl` block (inherent or trait impl).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImplBlock {
    pub attrs: Vec<Attr>,
    pub is_unsafe: bool,
    pub is_negative: bool,
    pub is_const: bool,
    pub is_default: bool,
    pub generic_params: Vec<GenericParam>,
    pub trait_path: Option<Path>,
    pub self_ty: Ty,
    pub where_clause: Vec<WherePred>,
    pub items: Vec<Item>,
    pub span: Span,
}

/// Trait definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraitDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub is_unsafe: bool,
    pub is_auto: bool,
    pub name: String,
    pub name_span: Span,
    pub generic_params: Vec<GenericParam>,
    pub supertraits: Vec<TypeBound>,
    pub where_clause: Vec<WherePred>,
    pub items: Vec<Item>,
    pub span: Span,
}

/// Module declaration (`mod foo { ... }` or `mod foo;`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    /// `Some(items)` for inline `mod foo { ... }`, `None` for `mod foo;`.
    pub items: Option<Vec<Item>>,
    pub span: Span,
}

/// `use` import declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UseDecl {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub tree: UseTree,
    pub span: Span,
}

/// Recursive `use` tree node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UseTree {
    pub prefix: Option<Path>,
    pub kind: UseTreeKind,
    pub span: Span,
}

/// Leaf or branch of a `UseTree`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UseTreeKind {
    Simple {
        alias: Option<String>,
        alias_span: Option<Span>,
    },
    Glob,
    Group(Vec<UseTree>),
}

/// Flattened representation of a single imported path from a `UseTree`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FlatUse {
    pub segments: Vec<String>,
    pub leading_colon: bool,
    pub is_glob: bool,
    pub alias: Option<String>,
    pub span: Span,
}

impl UseTree {
    /// Expands nested `use` groups into a flat list of imported paths.
    pub fn flatten(&self) -> Vec<FlatUse> {
        let mut out = Vec::new();
        self.flatten_into(Vec::new(), false, &mut out);
        out
    }

    fn flatten_into(
        &self,
        mut base_segments: Vec<String>,
        mut leading_colon: bool,
        out: &mut Vec<FlatUse>,
    ) {
        if let Some(prefix) = &self.prefix {
            if base_segments.is_empty() && prefix.leading_colon {
                leading_colon = true;
            }
            for seg in &prefix.segments {
                base_segments.push(seg.ident.clone());
            }
        }
        match &self.kind {
            UseTreeKind::Simple { alias, .. } => {
                // `use a::{self};` or `use a::{self as x};` collapses trailing `self` when nested
                if base_segments.len() > 1 && base_segments.last().is_some_and(|s| s == "self") {
                    base_segments.pop();
                }
                out.push(FlatUse {
                    segments: base_segments,
                    leading_colon,
                    is_glob: false,
                    alias: alias.clone(),
                    span: self.span,
                });
            }
            UseTreeKind::Glob => {
                out.push(FlatUse {
                    segments: base_segments,
                    leading_colon,
                    is_glob: true,
                    alias: None,
                    span: self.span,
                });
            }
            UseTreeKind::Group(children) => {
                for child in children {
                    child.flatten_into(base_segments.clone(), leading_colon, out);
                }
            }
        }
    }
}

/// `const` item definition.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub ty: Ty,
    pub value: Option<Expr>,
    pub span: Span,
}

/// `static` item definition (`static mut` preserved with `is_mut`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StaticDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub is_mut: bool,
    pub is_unsafe: bool,
    pub is_safe: bool,
    pub name: String,
    pub name_span: Span,
    pub ty: Ty,
    pub value: Option<Expr>,
    pub span: Span,
}

/// `type` alias item.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeAliasDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub generic_params: Vec<GenericParam>,
    pub bounds: Vec<TypeBound>,
    pub where_clause: Vec<WherePred>,
    pub ty: Option<Ty>,
    pub span: Span,
}

/// `extern` block or `extern crate` item (forbidden in Tine §2.3, preserved for diagnostics).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ExternDef {
    Block {
        attrs: Vec<Attr>,
        is_unsafe: bool,
        abi: Option<String>,
        items: Vec<Item>,
        span: Span,
    },
    Crate {
        attrs: Vec<Attr>,
        is_pub: bool,
        visibility: Visibility,
        name: String,
        alias: Option<String>,
        span: Span,
    },
}

impl ExternDef {
    pub fn span(&self) -> Span {
        match self {
            ExternDef::Block { span, .. } => *span,
            ExternDef::Crate { span, .. } => *span,
        }
    }
}

/// `macro_rules!` or `macro` definition (forbidden in Tine §2.3, preserved for diagnostics).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MacroRulesDef {
    pub attrs: Vec<Attr>,
    pub is_pub: bool,
    pub visibility: Visibility,
    pub name: String,
    pub name_span: Span,
    pub is_macro_2: bool,
    pub body_text: String,
    pub span: Span,
}

/// Generic parameter on a function, type, impl, or trait.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum GenericParam {
    Type(TypeParam),
    Lifetime(LifetimeParam),
    Const(ConstParam),
}

impl GenericParam {
    pub fn span(&self) -> Span {
        match self {
            GenericParam::Type(p) => p.span,
            GenericParam::Lifetime(p) => p.span,
            GenericParam::Const(p) => p.span,
        }
    }
}

/// Type generic parameter (`T: Bound = Default`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypeParam {
    pub attrs: Vec<Attr>,
    pub name: String,
    pub name_span: Span,
    pub bounds: Vec<TypeBound>,
    pub default: Option<Ty>,
    pub span: Span,
}

/// Lifetime generic parameter (`'a: 'b`, forbidden in Tine §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LifetimeParam {
    pub attrs: Vec<Attr>,
    pub name: String,
    pub bounds: Vec<String>,
    pub span: Span,
}

/// Const generic parameter (`const N: usize = 4`, forbidden in Tine §2.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstParam {
    pub attrs: Vec<Attr>,
    pub name: String,
    pub name_span: Span,
    pub ty: Ty,
    pub default: Option<Expr>,
    pub span: Span,
}

/// Predicate inside a `where` clause.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WherePred {
    pub for_lifetimes: Vec<String>,
    pub kind: WherePredKind,
    pub span: Span,
}

/// Kind of `where` predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum WherePredKind {
    Type {
        ty: Ty,
        bounds: Vec<TypeBound>,
    },
    Lifetime {
        lifetime: String,
        bounds: Vec<String>,
    },
}

/// Bound on a type parameter, `impl Trait`, `dyn Trait`, or `where` predicate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TypeBound {
    Trait {
        is_maybe: bool,
        for_lifetimes: Vec<String>,
        path: Path,
        span: Span,
    },
    Lifetime {
        name: String,
        span: Span,
    },
    Use {
        args: Vec<String>,
        span: Span,
    },
    Error(Span),
}

impl TypeBound {
    pub fn span(&self) -> Span {
        match self {
            TypeBound::Trait { span, .. } => *span,
            TypeBound::Lifetime { span, .. } => *span,
            TypeBound::Use { span, .. } => *span,
            TypeBound::Error(span) => *span,
        }
    }
}

/// Path (e.g., `std::vec::Vec::<i32>`, `<T as Iterator>::Item`, `Fn(&str) -> bool`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Path {
    pub leading_colon: bool,
    pub qualified_self: Option<QualifiedSelf>,
    pub segments: Vec<PathSegment>,
    pub span: Span,
}

impl Path {
    /// If this is a simple single-segment identifier without leading `::`, qualified self,
    /// or generic arguments, returns its name.
    pub fn as_ident(&self) -> Option<&str> {
        if !self.leading_colon
            && self.qualified_self.is_none()
            && self.segments.len() == 1
            && self.segments[0].args.is_none()
        {
            Some(&self.segments[0].ident)
        } else {
            None
        }
    }

    /// Returns the identifier names of all segments in this path.
    pub fn segment_names(&self) -> Vec<&str> {
        self.segments.iter().map(|s| s.ident.as_str()).collect()
    }

    /// Formats the segment names joined by `::` (ignoring generic arguments).
    pub fn joined_names(&self) -> String {
        let mut out = String::new();
        if self.leading_colon {
            out.push_str("::");
        }
        for (i, seg) in self.segments.iter().enumerate() {
            if i > 0 {
                out.push_str("::");
            }
            out.push_str(&seg.ident);
        }
        out
    }

    /// Returns the canonical built-in macro name when this path names one of Tine's
    /// 15 supported built-in macros either unqualified or via `[::]{std,core,alloc}::`
    /// or `[::]tine_std::prelude::`.
    pub fn builtin_macro_name(&self) -> Option<&str> {
        if self.qualified_self.is_some() || self.segments.iter().any(|s| s.args.is_some()) {
            return None;
        }
        let name = match self.segments.as_slice() {
            [single] if !self.leading_colon => single.ident.as_str(),
            [root, mac] if matches!(root.ident.as_str(), "std" | "core" | "alloc") => {
                mac.ident.as_str()
            }
            [krate, module, mac] if krate.ident == "tine_std" && module.ident == "prelude" => {
                mac.ident.as_str()
            }
            _ => return None,
        };
        match name {
            "println"
            | "eprintln"
            | "print"
            | "format"
            | "write"
            | "writeln"
            | "vec"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "assert_matches"
            | "matches"
            | "panic"
            | "unreachable"
            | "todo" => Some(name),
            _ => None,
        }
    }
}

/// Qualified self type anchor (`<T as Trait>` or `<T>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QualifiedSelf {
    pub ty: Box<Ty>,
    pub as_trait: Option<Box<Path>>,
    pub span: Span,
}

/// Single segment of a path (`name`, `name::<T>`, `Fn(A) -> B`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathSegment {
    pub ident: String,
    pub args: Option<PathArgs>,
    pub span: Span,
}

/// Generic arguments on a `PathSegment`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PathArgs {
    AngleBracketed {
        has_turbofish: bool,
        args: Vec<GenericArg>,
        span: Span,
    },
    Parenthesized {
        inputs: Vec<Ty>,
        output: Option<Box<Ty>>,
        span: Span,
    },
}

/// Generic argument inside `<...>`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum GenericArg {
    Type(Ty),
    Lifetime {
        name: String,
        span: Span,
    },
    Const {
        expr: Expr,
        span: Span,
    },
    AssocType {
        name: String,
        args: Option<PathArgs>,
        ty: Option<Ty>,
        bounds: Vec<TypeBound>,
        span: Span,
    },
}

/// Statement inside a block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum Stmt {
    Let(LetStmt),
    Expr(Expr, bool /* has_semi */),
    Item(Box<Item>),
    Empty,
}

impl Stmt {
    pub fn span(&self) -> Span {
        match self {
            Stmt::Let(s) => s.span,
            Stmt::Expr(e, _) => e.span(),
            Stmt::Item(i) => i.span(),
            Stmt::Empty => Span::dummy(),
        }
    }
}

/// `let` binding statement, including optional type annotation, initializer, and `else` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LetStmt {
    pub attrs: Vec<Attr>,
    pub pat: Pat,
    pub ty: Option<Ty>,
    pub init: Option<Expr>,
    pub else_branch: Option<Block>,
    pub span: Span,
}

/// Block expression (`{ ... }`, `unsafe { ... }`, `'label: { ... }`, `async { ... }`, `async move { ... }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Block {
    pub attrs: Vec<Attr>,
    pub label: Option<String>,
    pub label_span: Option<Span>,
    pub is_unsafe: bool,
    pub is_async: bool,
    pub is_move: bool,
    pub is_const: bool,
    pub is_try: bool,
    /// True if `gen { ... }` (Edition 2024 generator block, forbidden in Tine).
    pub is_gen_block: bool,
    pub stmts: Vec<Stmt>,
    pub tail_expr: Option<Box<Expr>>,
    pub span: Span,
}

/// Expression AST node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Expr {
    Lit(Lit),
    Path(Path),
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        span: Span,
    },
    MethodCall {
        receiver: Box<Expr>,
        method: String,
        method_span: Span,
        turbofish: Vec<GenericArg>,
        has_turbofish: bool,
        args: Vec<Expr>,
        span: Span,
    },
    Field {
        base: Box<Expr>,
        field: String,
        field_span: Span,
        span: Span,
    },
    Index {
        base: Box<Expr>,
        index: Box<Expr>,
        span: Span,
    },
    Tuple {
        elems: Vec<Expr>,
        span: Span,
    },
    Array {
        kind: ArrayKind,
        span: Span,
    },
    StructLit {
        path: Path,
        fields: Vec<StructLitField>,
        rest: Option<Box<Expr>>,
        span: Span,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
        span: Span,
    },
    Reference {
        is_mut: bool,
        expr: Box<Expr>,
        span: Span,
    },
    RawRef {
        is_mut: bool,
        expr: Box<Expr>,
        span: Span,
    },
    Binary {
        op: BinOp,
        lhs: Box<Expr>,
        rhs: Box<Expr>,
        span: Span,
    },
    Cast {
        expr: Box<Expr>,
        ty: Ty,
        span: Span,
    },
    Try {
        expr: Box<Expr>,
        span: Span,
    },
    Await {
        expr: Box<Expr>,
        span: Span,
    },
    Block(Block),
    If {
        cond: Box<Expr>,
        then_branch: Block,
        else_branch: Option<Box<Expr>>,
        span: Span,
    },
    Let {
        pat: Box<Pat>,
        expr: Box<Expr>,
        span: Span,
    },
    Match {
        expr: Box<Expr>,
        arms: Vec<MatchArm>,
        span: Span,
    },
    Loop {
        label: Option<String>,
        label_span: Option<Span>,
        body: Block,
        span: Span,
    },
    While {
        label: Option<String>,
        label_span: Option<Span>,
        cond: Box<Expr>,
        body: Block,
        span: Span,
    },
    For {
        label: Option<String>,
        label_span: Option<Span>,
        pat: Pat,
        iter: Box<Expr>,
        body: Block,
        span: Span,
    },
    Break {
        label: Option<String>,
        label_span: Option<Span>,
        value: Option<Box<Expr>>,
        span: Span,
    },
    Continue {
        label: Option<String>,
        label_span: Option<Span>,
        span: Span,
    },
    Return {
        value: Option<Box<Expr>>,
        span: Span,
    },
    Closure {
        is_move: bool,
        is_async: bool,
        is_const: bool,
        is_gen_closure: bool,
        params: Vec<ClosureParam>,
        ret_ty: Option<Ty>,
        body: Box<Expr>,
        span: Span,
    },
    Range {
        start: Option<Box<Expr>>,
        end: Option<Box<Expr>>,
        inclusive: bool,
        span: Span,
    },
    MacroCall(MacroCall),
    Paren {
        expr: Box<Expr>,
        span: Span,
    },
    Underscore(Span),
    Unsupported {
        kind: String,
        text: String,
        span: Span,
    },
    Error(Span),
}

impl Expr {
    /// Returns the source span of this expression.
    pub fn span(&self) -> Span {
        match self {
            Expr::Lit(l) => l.span(),
            Expr::Path(p) => p.span,
            Expr::Call { span, .. }
            | Expr::MethodCall { span, .. }
            | Expr::Field { span, .. }
            | Expr::Index { span, .. }
            | Expr::Tuple { span, .. }
            | Expr::Array { span, .. }
            | Expr::StructLit { span, .. }
            | Expr::Unary { span, .. }
            | Expr::Reference { span, .. }
            | Expr::RawRef { span, .. }
            | Expr::Binary { span, .. }
            | Expr::Cast { span, .. }
            | Expr::Try { span, .. }
            | Expr::Await { span, .. }
            | Expr::If { span, .. }
            | Expr::Let { span, .. }
            | Expr::Match { span, .. }
            | Expr::Loop { span, .. }
            | Expr::While { span, .. }
            | Expr::For { span, .. }
            | Expr::Break { span, .. }
            | Expr::Continue { span, .. }
            | Expr::Return { span, .. }
            | Expr::Closure { span, .. }
            | Expr::Range { span, .. }
            | Expr::Paren { span, .. }
            | Expr::Unsupported { span, .. } => *span,
            Expr::Block(b) => b.span,
            Expr::MacroCall(m) => m.span,
            Expr::Underscore(s) | Expr::Error(s) => *s,
        }
    }

    /// Strips any outer `Expr::Paren` wrappers.
    pub fn peel_parens(&self) -> &Expr {
        let mut cur = self;
        while let Expr::Paren { expr, .. } = cur {
            cur = expr;
        }
        cur
    }
}

/// Array literal kind (`[a, b, c]` or `[v; n]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ArrayKind {
    List(Vec<Expr>),
    Repeat { value: Box<Expr>, count: Box<Expr> },
}

/// Field initializer in a struct literal (`S { x, y: 2, ..rest }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructLitField {
    pub attrs: Vec<Attr>,
    pub name: String,
    pub name_span: Span,
    pub value: Expr,
    pub is_shorthand: bool,
    pub span: Span,
}

/// Match arm inside a `match` expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchArm {
    pub attrs: Vec<Attr>,
    pub pat: Pat,
    pub guard: Option<Expr>,
    pub body: Expr,
    pub span: Span,
}

/// Parameter in a closure expression.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClosureParam {
    pub attrs: Vec<Attr>,
    pub pat: Pat,
    pub ty: Option<Ty>,
    pub span: Span,
}

/// Unary prefix operators (`-`, `!`, `*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnaryOp {
    Neg,
    Not,
    Deref,
}

/// Binary operators (arithmetic, bitwise, logical, comparison, assignment, compound assignment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
    And,
    Or,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Assign,
    AddAssign,
    SubAssign,
    MulAssign,
    DivAssign,
    RemAssign,
    BitAndAssign,
    BitOrAssign,
    BitXorAssign,
    ShlAssign,
    ShrAssign,
}

impl BinOp {
    /// Returns `true` for `=` and compound assignments (`+=`, etc.).
    pub fn is_assignment(self) -> bool {
        matches!(
            self,
            BinOp::Assign
                | BinOp::AddAssign
                | BinOp::SubAssign
                | BinOp::MulAssign
                | BinOp::DivAssign
                | BinOp::RemAssign
                | BinOp::BitAndAssign
                | BinOp::BitOrAssign
                | BinOp::BitXorAssign
                | BinOp::ShlAssign
                | BinOp::ShrAssign
        )
    }

    /// For compound assignment operators (`+=`, etc.), returns the underlying binary operator.
    pub fn compound_op(self) -> Option<BinOp> {
        match self {
            BinOp::AddAssign => Some(BinOp::Add),
            BinOp::SubAssign => Some(BinOp::Sub),
            BinOp::MulAssign => Some(BinOp::Mul),
            BinOp::DivAssign => Some(BinOp::Div),
            BinOp::RemAssign => Some(BinOp::Rem),
            BinOp::BitAndAssign => Some(BinOp::BitAnd),
            BinOp::BitOrAssign => Some(BinOp::BitOr),
            BinOp::BitXorAssign => Some(BinOp::BitXor),
            BinOp::ShlAssign => Some(BinOp::Shl),
            BinOp::ShrAssign => Some(BinOp::Shr),
            _ => None,
        }
    }

    /// Returns `true` for comparison operators (`==`, `!=`, `<`, `<=`, `>`, `>=`).
    pub fn is_comparison(self) -> bool {
        matches!(
            self,
            BinOp::Eq | BinOp::Ne | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge
        )
    }

    /// Returns `true` for short-circuit logical operators (`&&`, `||`).
    pub fn is_logical(self) -> bool {
        matches!(self, BinOp::And | BinOp::Or)
    }
}

/// Literal value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Lit {
    Int(IntLit),
    Float(FloatLit),
    Bool {
        value: bool,
        span: Span,
    },
    Char {
        value: char,
        raw: String,
        valid: bool,
        span: Span,
    },
    Str {
        value: String,
        raw: String,
        is_raw: bool,
        valid: bool,
        span: Span,
    },
    Byte {
        value: u8,
        raw: String,
        valid: bool,
        span: Span,
    },
    ByteStr {
        value: Vec<u8>,
        raw: String,
        is_raw: bool,
        valid: bool,
        span: Span,
    },
    CStr {
        value: Vec<u8>,
        raw: String,
        is_raw: bool,
        valid: bool,
        span: Span,
    },
}

impl Lit {
    pub fn span(&self) -> Span {
        match self {
            Lit::Int(v) => v.span,
            Lit::Float(v) => v.span,
            Lit::Bool { span, .. }
            | Lit::Char { span, .. }
            | Lit::Str { span, .. }
            | Lit::Byte { span, .. }
            | Lit::ByteStr { span, .. }
            | Lit::CStr { span, .. } => *span,
        }
    }
}

/// Integer literal (`123`, `0xff_u8`, `1_000i64`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IntLit {
    pub raw: String,
    pub value: Option<u128>,
    pub suffix: Option<String>,
    pub radix: u8,
    pub span: Span,
}

/// Float literal (`3.14`, `1e-5_f64`, `123f32`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FloatLit {
    pub raw: String,
    pub value_str: String,
    pub value: Option<f64>,
    pub suffix: Option<String>,
    pub span: Span,
}

/// Macro invocation (`println!(...)`, `vec![...]`, `matches!(...)`, etc.).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MacroCall {
    pub attrs: Vec<Attr>,
    pub path: Path,
    pub delimiter: MacroDelimiter,
    pub args_text: String,
    pub args_span: Span,
    pub args: MacroArgs,
    pub span: Span,
}

impl MacroCall {
    /// Returns the macro identifier if this is a simple unqualified macro call (e.g. `"println"`).
    pub fn macro_name(&self) -> Option<&str> {
        self.path.as_ident()
    }

    /// Returns the canonical built-in macro name for unqualified or standard/prelude-qualified
    /// calls to one of Tine's 15 built-in macros (excluding disallowed macros such as
    /// `cfg_select!` and `debug_assert_matches!`).
    pub fn builtin_macro_name(&self) -> Option<&str> {
        self.path.builtin_macro_name()
    }
}

/// Delimiter enclosing a macro invocation's token tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MacroDelimiter {
    Paren,
    Bracket,
    Brace,
}

/// Named or positional format argument inside `println!`, `format!`, `write!`, `assert!`, etc.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FormatArg {
    pub name: Option<String>,
    pub name_span: Option<Span>,
    pub value: Expr,
    pub span: Span,
}

/// Structured arguments parsed for Tine's built-in macros.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MacroArgs {
    /// `vec![e1, e2, ...]` or `vec![]`
    Exprs(Vec<Expr>),
    /// `vec![value; count]`
    Repeat {
        value: Box<Expr>,
        count: Box<Expr>,
    },
    /// `matches!(expr, pat)` or `matches!(expr, pat if guard)`
    Matches {
        expr: Box<Expr>,
        pat: Box<Pat>,
        guard: Option<Box<Expr>>,
    },
    /// `println!`, `eprintln!`, `print!`, `format!`, `write!`, `writeln!`, `panic!`, `unreachable!`, `todo!`
    Format {
        writer: Option<Box<Expr>>,
        template: Option<String>,
        template_span: Option<Span>,
        template_expr: Option<Box<Expr>>,
        args: Vec<FormatArg>,
    },
    /// `assert!(cond)` or `assert!(cond, "fmt", args...)`
    Assert {
        cond: Box<Expr>,
        template: Option<String>,
        template_span: Option<Span>,
        template_expr: Option<Box<Expr>>,
        args: Vec<FormatArg>,
    },
    /// `assert_eq!(left, right, ...)` or `assert_ne!(left, right, ...)`
    AssertEq {
        left: Box<Expr>,
        right: Box<Expr>,
        template: Option<String>,
        template_span: Option<Span>,
        template_expr: Option<Box<Expr>>,
        args: Vec<FormatArg>,
    },
    /// `assert_matches!(expr, pat [if guard] [, "fmt", args...])`
    AssertMatches {
        expr: Box<Expr>,
        pat: Box<Pat>,
        guard: Option<Box<Expr>>,
        pat_text: String,
        template: Option<String>,
        template_span: Option<Span>,
        template_expr: Option<Box<Expr>>,
        args: Vec<FormatArg>,
    },
    /// Unknown/user macro or unparseable macro arguments fallback.
    Raw(String),
}

/// Pattern AST node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Pat {
    Wildcard(Span),
    Ident {
        is_mut: bool,
        is_ref: bool,
        name: String,
        subpat: Option<Box<Pat>>,
        span: Span,
    },
    Lit {
        neg: bool,
        lit: Lit,
        span: Span,
    },
    Tuple {
        elems: Vec<Pat>,
        span: Span,
    },
    Slice {
        elems: Vec<Pat>,
        span: Span,
    },
    Struct {
        path: Path,
        fields: Vec<StructPatField>,
        has_rest: bool,
        span: Span,
    },
    TupleStruct {
        path: Path,
        elems: Vec<Pat>,
        span: Span,
    },
    Path {
        path: Path,
        span: Span,
    },
    Or {
        pats: Vec<Pat>,
        span: Span,
    },
    Rest(Span),
    Range {
        start: Option<Box<Pat>>,
        end: Option<Box<Pat>>,
        inclusive: bool,
        span: Span,
    },
    Ref {
        is_mut: bool,
        pat: Box<Pat>,
        span: Span,
    },
    Paren {
        pat: Box<Pat>,
        span: Span,
    },
    MacroCall(MacroCall),
    Unsupported {
        kind: String,
        text: String,
        span: Span,
    },
    Error(Span),
}

impl Pat {
    pub fn span(&self) -> Span {
        match self {
            Pat::Wildcard(s) | Pat::Rest(s) | Pat::Error(s) => *s,
            Pat::Ident { span, .. }
            | Pat::Lit { span, .. }
            | Pat::Tuple { span, .. }
            | Pat::Slice { span, .. }
            | Pat::Struct { span, .. }
            | Pat::TupleStruct { span, .. }
            | Pat::Path { span, .. }
            | Pat::Or { span, .. }
            | Pat::Range { span, .. }
            | Pat::Ref { span, .. }
            | Pat::Paren { span, .. }
            | Pat::Unsupported { span, .. } => *span,
            Pat::MacroCall(m) => m.span,
        }
    }

    /// Strips any outer `Pat::Paren` wrappers.
    pub fn peel_parens(&self) -> &Pat {
        let mut cur = self;
        while let Pat::Paren { pat, .. } = cur {
            cur = pat;
        }
        cur
    }
}

/// Field pattern in a struct pattern (`Point { x, y: py, .. }`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StructPatField {
    pub attrs: Vec<Attr>,
    pub name: String,
    pub name_span: Span,
    pub pat: Pat,
    pub is_shorthand: bool,
    pub span: Span,
}

/// Type AST node.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Ty {
    Path(Path),
    Ref {
        is_mut: bool,
        lifetime: Option<String>,
        inner: Box<Ty>,
        span: Span,
    },
    RawPtr {
        is_mut: bool,
        inner: Box<Ty>,
        span: Span,
    },
    Tuple {
        elems: Vec<Ty>,
        span: Span,
    },
    Slice {
        inner: Box<Ty>,
        span: Span,
    },
    Array {
        inner: Box<Ty>,
        len: Option<Box<Expr>>,
        span: Span,
    },
    ImplTrait {
        bounds: Vec<TypeBound>,
        span: Span,
    },
    DynTrait {
        bounds: Vec<TypeBound>,
        span: Span,
    },
    FnPtr {
        is_unsafe: bool,
        is_async: bool,
        is_const: bool,
        abi: Option<String>,
        params: Vec<Ty>,
        is_variadic: bool,
        ret: Option<Box<Ty>>,
        span: Span,
    },
    For {
        lifetimes: Vec<LifetimeParam>,
        inner: Box<Ty>,
        span: Span,
    },
    Paren {
        inner: Box<Ty>,
        span: Span,
    },
    Infer(Span),
    Never(Span),
    Unit(Span),
    MacroCall(MacroCall),
    Unsupported {
        kind: String,
        text: String,
        span: Span,
    },
    Error(Span),
}

impl Ty {
    pub fn span(&self) -> Span {
        match self {
            Ty::Path(p) => p.span,
            Ty::Ref { span, .. }
            | Ty::RawPtr { span, .. }
            | Ty::Tuple { span, .. }
            | Ty::Slice { span, .. }
            | Ty::Array { span, .. }
            | Ty::ImplTrait { span, .. }
            | Ty::DynTrait { span, .. }
            | Ty::FnPtr { span, .. }
            | Ty::For { span, .. }
            | Ty::Paren { span, .. }
            | Ty::Unsupported { span, .. } => *span,
            Ty::Infer(s) | Ty::Never(s) | Ty::Unit(s) | Ty::Error(s) => *s,
            Ty::MacroCall(m) => m.span,
        }
    }

    /// Strips any outer `Ty::Paren` wrappers.
    pub fn peel_parens(&self) -> &Ty {
        let mut cur = self;
        while let Ty::Paren { inner, .. } = cur {
            cur = inner;
        }
        cur
    }
}
