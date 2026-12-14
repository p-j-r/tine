use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use crate::generated_caps::{
    CAP_TYPES, CX_FIELDS, CapTypeSpec, FREE_CAP_FNS, FreeFnSpec, MethodSpec, ReceiverKind,
};
use crate::hir::{CapTyKind, CheckedTy, ClosureKind, DeriveKind, IterKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawStructId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawEnumId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawTraitId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawFnId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RawClosureId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuiltinTrait {
    Copy,
    Clone,
    Debug,
    Display,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    TineJson,
    FromStr,
    ToString,
    From,
    Into,
    FmtWrite,
    Iterator,
    IntoIterator,
    FromIterator,
    DoubleEndedIterator,
    ExactSizeIterator,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Neg,
    Not,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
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
    Index,
    IndexMut,
    Deref,
    DerefMut,
    Error,
    Future,
    IntoFuture,
}

impl BuiltinTrait {
    pub fn from_name(name: &str) -> Option<Self> {
        let simple = name.rsplit("::").next().unwrap_or(name).trim();
        match simple {
            "Copy" => Some(Self::Copy),
            "Clone" => Some(Self::Clone),
            "Debug" => Some(Self::Debug),
            "Display" => Some(Self::Display),
            "PartialEq" => Some(Self::PartialEq),
            "Eq" => Some(Self::Eq),
            "PartialOrd" => Some(Self::PartialOrd),
            "Ord" => Some(Self::Ord),
            "Hash" => Some(Self::Hash),
            "Default" => Some(Self::Default),
            "TineJson" => Some(Self::TineJson),
            "FromStr" => Some(Self::FromStr),
            "ToString" => Some(Self::ToString),
            "From" => Some(Self::From),
            "Into" => Some(Self::Into),
            "Write" => Some(Self::FmtWrite),
            "Iterator" => Some(Self::Iterator),
            "IntoIterator" => Some(Self::IntoIterator),
            "FromIterator" => Some(Self::FromIterator),
            "DoubleEndedIterator" => Some(Self::DoubleEndedIterator),
            "ExactSizeIterator" => Some(Self::ExactSizeIterator),
            "Add" => Some(Self::Add),
            "Sub" => Some(Self::Sub),
            "Mul" => Some(Self::Mul),
            "Div" => Some(Self::Div),
            "Rem" => Some(Self::Rem),
            "Neg" => Some(Self::Neg),
            "Not" => Some(Self::Not),
            "BitAnd" => Some(Self::BitAnd),
            "BitOr" => Some(Self::BitOr),
            "BitXor" => Some(Self::BitXor),
            "Shl" => Some(Self::Shl),
            "Shr" => Some(Self::Shr),
            "AddAssign" => Some(Self::AddAssign),
            "SubAssign" => Some(Self::SubAssign),
            "MulAssign" => Some(Self::MulAssign),
            "DivAssign" => Some(Self::DivAssign),
            "RemAssign" => Some(Self::RemAssign),
            "BitAndAssign" => Some(Self::BitAndAssign),
            "BitOrAssign" => Some(Self::BitOrAssign),
            "BitXorAssign" => Some(Self::BitXorAssign),
            "ShlAssign" => Some(Self::ShlAssign),
            "ShrAssign" => Some(Self::ShrAssign),
            "Index" => Some(Self::Index),
            "IndexMut" => Some(Self::IndexMut),
            "Deref" => Some(Self::Deref),
            "DerefMut" => Some(Self::DerefMut),
            "Error" => Some(Self::Error),
            "Future" => Some(Self::Future),
            "IntoFuture" => Some(Self::IntoFuture),
            _ => None,
        }
    }

    pub fn from_derive(d: DeriveKind) -> Self {
        match d {
            DeriveKind::Copy => Self::Copy,
            DeriveKind::Clone => Self::Clone,
            DeriveKind::Debug => Self::Debug,
            DeriveKind::PartialEq => Self::PartialEq,
            DeriveKind::Eq => Self::Eq,
            DeriveKind::PartialOrd => Self::PartialOrd,
            DeriveKind::Ord => Self::Ord,
            DeriveKind::Hash => Self::Hash,
            DeriveKind::Default => Self::Default,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Copy => "Copy",
            Self::Clone => "Clone",
            Self::Debug => "Debug",
            Self::Display => "Display",
            Self::PartialEq => "PartialEq",
            Self::Eq => "Eq",
            Self::PartialOrd => "PartialOrd",
            Self::Ord => "Ord",
            Self::Hash => "Hash",
            Self::Default => "Default",
            Self::TineJson => "TineJson",
            Self::FromStr => "FromStr",
            Self::ToString => "ToString",
            Self::From => "From",
            Self::Into => "Into",
            Self::FmtWrite => "Write",
            Self::Iterator => "Iterator",
            Self::IntoIterator => "IntoIterator",
            Self::FromIterator => "FromIterator",
            Self::DoubleEndedIterator => "DoubleEndedIterator",
            Self::ExactSizeIterator => "ExactSizeIterator",
            Self::Add => "Add",
            Self::Sub => "Sub",
            Self::Mul => "Mul",
            Self::Div => "Div",
            Self::Rem => "Rem",
            Self::Neg => "Neg",
            Self::Not => "Not",
            Self::BitAnd => "BitAnd",
            Self::BitOr => "BitOr",
            Self::BitXor => "BitXor",
            Self::Shl => "Shl",
            Self::Shr => "Shr",
            Self::AddAssign => "AddAssign",
            Self::SubAssign => "SubAssign",
            Self::MulAssign => "MulAssign",
            Self::DivAssign => "DivAssign",
            Self::RemAssign => "RemAssign",
            Self::BitAndAssign => "BitAndAssign",
            Self::BitOrAssign => "BitOrAssign",
            Self::BitXorAssign => "BitXorAssign",
            Self::ShlAssign => "ShlAssign",
            Self::ShrAssign => "ShrAssign",
            Self::Index => "Index",
            Self::IndexMut => "IndexMut",
            Self::Deref => "Deref",
            Self::DerefMut => "DerefMut",
            Self::Error => "Error",
            Self::Future => "Future",
            Self::IntoFuture => "IntoFuture",
        }
    }
}

/// Inference-time type representation with union-find type variables.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum InferTy {
    TyVar(usize),
    IntVar(usize),
    FloatVar(usize),
    GenericParam {
        index: usize,
        name: String,
    },
    SelfTy,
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
    Unit,
    Never,
    Str,
    String,
    Slice(Box<InferTy>),
    Array {
        elem: Box<InferTy>,
        len: usize,
    },
    Ref {
        is_mut: bool,
        inner: Box<InferTy>,
    },
    Tuple(Vec<InferTy>),
    Vec(Box<InferTy>),
    Option(Box<InferTy>),
    Result {
        ok: Box<InferTy>,
        err: Box<InferTy>,
    },
    Box(Box<InferTy>),
    BTreeMap {
        key: Box<InferTy>,
        val: Box<InferTy>,
    },
    BTreeSet(Box<InferTy>),
    HashMap {
        key: Box<InferTy>,
        val: Box<InferTy>,
    },
    HashSet(Box<InferTy>),
    MapEntry {
        key: Box<InferTy>,
        val: Box<InferTy>,
        is_btree: bool,
    },
    Range(Box<InferTy>),
    RangeInclusive(Box<InferTy>),
    Ordering,
    Cap(CapTyKind),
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
    FmtDebugStruct,
    FmtDebugTuple,
    FmtDebugList,
    FmtDebugSet,
    FmtDebugMap,
    DynError,
    Rc(Box<InferTy>),
    Weak(Box<InferTy>),
    RefCell(Box<InferTy>),
    Cell(Box<InferTy>),
    RefGuard {
        mut_borrow: bool,
        inner: Box<InferTy>,
    },
    BorrowError,
    BorrowMutError,
    Struct {
        id: RawStructId,
        args: Vec<InferTy>,
    },
    Enum {
        id: RawEnumId,
        args: Vec<InferTy>,
    },
    DynTrait {
        id: RawTraitId,
        args: Vec<InferTy>,
    },
    DynFn {
        kind: ClosureKind,
        params: Vec<InferTy>,
        ret: Box<InferTy>,
    },
    ImplFn {
        kind: ClosureKind,
        params: Vec<InferTy>,
        ret: Box<InferTy>,
    },
    FnDef {
        fn_id: RawFnId,
        type_args: Vec<InferTy>,
        params: Vec<InferTy>,
        ret: Box<InferTy>,
    },
    BuiltinFnDef {
        path: String,
        type_args: Vec<InferTy>,
        params: Vec<InferTy>,
        ret: Box<InferTy>,
    },
    FnPtr {
        params: Vec<InferTy>,
        ret: Box<InferTy>,
    },
    Closure {
        id: RawClosureId,
        params: Vec<InferTy>,
        ret: Box<InferTy>,
        kind: ClosureKind,
        has_captures: bool,
    },
    Iterator {
        item: Box<InferTy>,
        kind: IterKind,
        double_ended: bool,
    },
    ImplIter {
        id: usize,
        item: Box<InferTy>,
        double_ended: bool,
    },
    Future(Box<InferTy>),
    /// Used in capability method signatures like `impl Into<String>` or `impl Into<Grant>`.
    ImplInto(Box<InferTy>),
    Error,
}

impl InferTy {
    pub fn is_integer(&self) -> bool {
        matches!(
            self,
            Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
                | Self::I128
                | Self::Isize
                | Self::U8
                | Self::U16
                | Self::U32
                | Self::U64
                | Self::U128
                | Self::Usize
                | Self::IntVar(_)
        )
    }

    pub fn is_concrete_integer(&self) -> bool {
        matches!(
            self,
            Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
                | Self::I128
                | Self::Isize
                | Self::U8
                | Self::U16
                | Self::U32
                | Self::U64
                | Self::U128
                | Self::Usize
        )
    }

    pub fn is_signed_integer(&self) -> bool {
        matches!(
            self,
            Self::I8
                | Self::I16
                | Self::I32
                | Self::I64
                | Self::I128
                | Self::Isize
                | Self::IntVar(_)
        )
    }

    pub fn is_float(&self) -> bool {
        matches!(self, Self::F32 | Self::F64 | Self::FloatVar(_))
    }

    pub fn is_numeric(&self) -> bool {
        self.is_integer() || self.is_float()
    }

    pub fn is_callable(&self) -> bool {
        matches!(
            self,
            Self::FnDef { .. }
                | Self::BuiltinFnDef { .. }
                | Self::FnPtr { .. }
                | Self::Closure { .. }
        )
    }
}

#[derive(Debug, Clone)]
enum VarState {
    Unbound,
    IntUnbound,
    FloatUnbound,
    Link(InferTy),
}

/// Union-find type inference context.
#[derive(Debug, Default, Clone)]
pub struct TypeCtx {
    vars: Vec<VarState>,
}

impl TypeCtx {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fresh_var(&mut self) -> InferTy {
        let id = self.vars.len();
        self.vars.push(VarState::Unbound);
        InferTy::TyVar(id)
    }

    pub fn fresh_int_var(&mut self) -> InferTy {
        let id = self.vars.len();
        self.vars.push(VarState::IntUnbound);
        InferTy::IntVar(id)
    }

    pub fn fresh_float_var(&mut self) -> InferTy {
        let id = self.vars.len();
        self.vars.push(VarState::FloatUnbound);
        InferTy::FloatVar(id)
    }

    pub fn bind_error_var(&mut self, id: usize) {
        if let Some(slot) = self.vars.get_mut(id) {
            *slot = VarState::Link(InferTy::Error);
        }
    }

    /// Resolves outer union-find links without recursing into child type arguments.
    pub fn resolve_shallow(&mut self, ty: &InferTy) -> InferTy {
        match ty {
            InferTy::TyVar(id) | InferTy::IntVar(id) | InferTy::FloatVar(id) => {
                match self.vars.get(*id).cloned() {
                    Some(VarState::Link(target)) => {
                        let root = self.resolve_shallow(&target);
                        if root != target {
                            self.vars[*id] = VarState::Link(root.clone());
                        }
                        root
                    }
                    _ => ty.clone(),
                }
            }
            _ => ty.clone(),
        }
    }

    pub fn peek_shallow(&self, ty: &InferTy) -> InferTy {
        let mut cur = ty.clone();
        while let InferTy::TyVar(id) | InferTy::IntVar(id) | InferTy::FloatVar(id) = &cur {
            match self.vars.get(*id) {
                Some(VarState::Link(target)) => cur = target.clone(),
                _ => break,
            }
        }
        cur
    }

    /// Recursively resolves all union-find variables inside `ty`.
    pub fn resolve_deep(&mut self, ty: &InferTy) -> InferTy {
        let shallow = self.resolve_shallow(ty);
        match shallow {
            InferTy::Slice(t) => InferTy::Slice(Box::new(self.resolve_deep(&t))),
            InferTy::Array { elem, len } => InferTy::Array {
                elem: Box::new(self.resolve_deep(&elem)),
                len,
            },
            InferTy::Ref { is_mut, inner } => InferTy::Ref {
                is_mut,
                inner: Box::new(self.resolve_deep(&inner)),
            },
            InferTy::Tuple(elems) => {
                InferTy::Tuple(elems.iter().map(|e| self.resolve_deep(e)).collect())
            }
            InferTy::Vec(t) => InferTy::Vec(Box::new(self.resolve_deep(&t))),
            InferTy::Option(t) => InferTy::Option(Box::new(self.resolve_deep(&t))),
            InferTy::Result { ok, err } => InferTy::Result {
                ok: Box::new(self.resolve_deep(&ok)),
                err: Box::new(self.resolve_deep(&err)),
            },
            InferTy::Box(t) => InferTy::Box(Box::new(self.resolve_deep(&t))),
            InferTy::Rc(t) => InferTy::Rc(Box::new(self.resolve_deep(&t))),
            InferTy::Weak(t) => InferTy::Weak(Box::new(self.resolve_deep(&t))),
            InferTy::RefCell(t) => InferTy::RefCell(Box::new(self.resolve_deep(&t))),
            InferTy::Cell(t) => InferTy::Cell(Box::new(self.resolve_deep(&t))),
            InferTy::RefGuard { mut_borrow, inner } => InferTy::RefGuard {
                mut_borrow,
                inner: Box::new(self.resolve_deep(&inner)),
            },
            InferTy::BTreeMap { key, val } => InferTy::BTreeMap {
                key: Box::new(self.resolve_deep(&key)),
                val: Box::new(self.resolve_deep(&val)),
            },
            InferTy::BTreeSet(t) => InferTy::BTreeSet(Box::new(self.resolve_deep(&t))),
            InferTy::HashMap { key, val } => InferTy::HashMap {
                key: Box::new(self.resolve_deep(&key)),
                val: Box::new(self.resolve_deep(&val)),
            },
            InferTy::HashSet(t) => InferTy::HashSet(Box::new(self.resolve_deep(&t))),
            InferTy::MapEntry { key, val, is_btree } => InferTy::MapEntry {
                key: Box::new(self.resolve_deep(&key)),
                val: Box::new(self.resolve_deep(&val)),
                is_btree,
            },
            InferTy::Range(t) => InferTy::Range(Box::new(self.resolve_deep(&t))),
            InferTy::RangeInclusive(t) => InferTy::RangeInclusive(Box::new(self.resolve_deep(&t))),
            InferTy::Struct { id, args } => InferTy::Struct {
                id,
                args: args.iter().map(|a| self.resolve_deep(a)).collect(),
            },
            InferTy::Enum { id, args } => InferTy::Enum {
                id,
                args: args.iter().map(|a| self.resolve_deep(a)).collect(),
            },
            InferTy::DynTrait { id, args } => InferTy::DynTrait {
                id,
                args: args.iter().map(|a| self.resolve_deep(a)).collect(),
            },
            InferTy::FnDef {
                fn_id,
                type_args,
                params,
                ret,
            } => InferTy::FnDef {
                fn_id,
                type_args: type_args.iter().map(|a| self.resolve_deep(a)).collect(),
                params: params.iter().map(|p| self.resolve_deep(p)).collect(),
                ret: Box::new(self.resolve_deep(&ret)),
            },
            InferTy::BuiltinFnDef {
                path,
                type_args,
                params,
                ret,
            } => InferTy::BuiltinFnDef {
                path,
                type_args: type_args.iter().map(|a| self.resolve_deep(a)).collect(),
                params: params.iter().map(|p| self.resolve_deep(p)).collect(),
                ret: Box::new(self.resolve_deep(&ret)),
            },
            InferTy::DynFn { kind, params, ret } => InferTy::DynFn {
                kind,
                params: params.iter().map(|p| self.resolve_deep(p)).collect(),
                ret: Box::new(self.resolve_deep(&ret)),
            },
            InferTy::ImplFn { kind, params, ret } => InferTy::ImplFn {
                kind,
                params: params.iter().map(|p| self.resolve_deep(p)).collect(),
                ret: Box::new(self.resolve_deep(&ret)),
            },
            InferTy::FnPtr { params, ret } => InferTy::FnPtr {
                params: params.iter().map(|p| self.resolve_deep(p)).collect(),
                ret: Box::new(self.resolve_deep(&ret)),
            },
            InferTy::Closure {
                id,
                params,
                ret,
                kind,
                has_captures,
            } => InferTy::Closure {
                id,
                params: params.iter().map(|p| self.resolve_deep(p)).collect(),
                ret: Box::new(self.resolve_deep(&ret)),
                kind,
                has_captures,
            },
            InferTy::Iterator {
                item,
                kind,
                double_ended,
            } => InferTy::Iterator {
                item: Box::new(self.resolve_deep(&item)),
                kind,
                double_ended,
            },
            InferTy::ImplIter {
                id,
                item,
                double_ended,
            } => InferTy::ImplIter {
                id,
                item: Box::new(self.resolve_deep(&item)),
                double_ended,
            },
            InferTy::Future(t) => InferTy::Future(Box::new(self.resolve_deep(&t))),
            InferTy::ImplInto(t) => InferTy::ImplInto(Box::new(self.resolve_deep(&t))),
            other => other,
        }
    }

    fn occurs_in(&mut self, var_id: usize, ty: &InferTy) -> bool {
        let resolved = self.resolve_shallow(ty);
        match resolved {
            InferTy::TyVar(id) | InferTy::IntVar(id) | InferTy::FloatVar(id) => id == var_id,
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
            | InferTy::ImplInto(t) => self.occurs_in(var_id, &t),
            InferTy::Result { ok, err } => {
                self.occurs_in(var_id, &ok) || self.occurs_in(var_id, &err)
            }
            InferTy::BTreeMap { key, val }
            | InferTy::HashMap { key, val }
            | InferTy::MapEntry { key, val, .. } => {
                self.occurs_in(var_id, &key) || self.occurs_in(var_id, &val)
            }
            InferTy::Tuple(elems) => elems.iter().any(|e| self.occurs_in(var_id, e)),
            InferTy::Struct { args, .. }
            | InferTy::Enum { args, .. }
            | InferTy::DynTrait { args, .. } => args.iter().any(|a| self.occurs_in(var_id, a)),
            InferTy::FnDef {
                type_args,
                params,
                ret,
                ..
            }
            | InferTy::BuiltinFnDef {
                type_args,
                params,
                ret,
                ..
            } => {
                type_args.iter().any(|a| self.occurs_in(var_id, a))
                    || params.iter().any(|p| self.occurs_in(var_id, p))
                    || self.occurs_in(var_id, &ret)
            }
            InferTy::FnPtr { params, ret }
            | InferTy::DynFn { params, ret, .. }
            | InferTy::ImplFn { params, ret, .. }
            | InferTy::Closure { params, ret, .. } => {
                params.iter().any(|p| self.occurs_in(var_id, p)) || self.occurs_in(var_id, &ret)
            }
            InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } => {
                self.occurs_in(var_id, &item)
            }
            _ => false,
        }
    }

    pub fn unify(&mut self, a: &InferTy, b: &InferTy) -> Result<(), String> {
        let a = self.resolve_shallow(a);
        let b = self.resolve_shallow(b);
        if a == b {
            return Ok(());
        }
        match (&a, &b) {
            (InferTy::Error, _) | (_, InferTy::Error) => Ok(()),

            (InferTy::TyVar(id), _) => {
                if self.occurs_in(*id, &b) {
                    return Err("cyclic type inference".into());
                }
                self.vars[*id] = VarState::Link(b);
                Ok(())
            }
            (_, InferTy::TyVar(id)) => {
                if self.occurs_in(*id, &a) {
                    return Err("cyclic type inference".into());
                }
                self.vars[*id] = VarState::Link(a);
                Ok(())
            }

            (InferTy::IntVar(id), other) if other.is_integer() => {
                if let InferTy::IntVar(other_id) = other
                    && *id == *other_id
                {
                    return Ok(());
                }
                self.vars[*id] = VarState::Link(b);
                Ok(())
            }
            (other, InferTy::IntVar(id)) if other.is_integer() => {
                self.vars[*id] = VarState::Link(a);
                Ok(())
            }

            (InferTy::FloatVar(id), other) if other.is_float() => {
                if let InferTy::FloatVar(other_id) = other
                    && *id == *other_id
                {
                    return Ok(());
                }
                self.vars[*id] = VarState::Link(b);
                Ok(())
            }
            (other, InferTy::FloatVar(id)) if other.is_float() => {
                self.vars[*id] = VarState::Link(a);
                Ok(())
            }

            (InferTy::Slice(x), InferTy::Slice(y))
            | (InferTy::Vec(x), InferTy::Vec(y))
            | (InferTy::Option(x), InferTy::Option(y))
            | (InferTy::Box(x), InferTy::Box(y))
            | (InferTy::Rc(x), InferTy::Rc(y))
            | (InferTy::Weak(x), InferTy::Weak(y))
            | (InferTy::RefCell(x), InferTy::RefCell(y))
            | (InferTy::Cell(x), InferTy::Cell(y))
            | (InferTy::BTreeSet(x), InferTy::BTreeSet(y))
            | (InferTy::HashSet(x), InferTy::HashSet(y))
            | (InferTy::Range(x), InferTy::Range(y))
            | (InferTy::RangeInclusive(x), InferTy::RangeInclusive(y))
            | (InferTy::Future(x), InferTy::Future(y)) => self.unify(x, y),
            (
                InferTy::RefGuard {
                    mut_borrow: m1,
                    inner: i1,
                },
                InferTy::RefGuard {
                    mut_borrow: m2,
                    inner: i2,
                },
            ) if m1 == m2 => self.unify(i1, i2),

            (InferTy::Array { elem: x, len: lx }, InferTy::Array { elem: y, len: ly }) => {
                if lx != ly {
                    return Err(format!("array length mismatch: expected {lx}, found {ly}"));
                }
                self.unify(x, y)
            }

            (
                InferTy::Ref {
                    is_mut: m1,
                    inner: i1,
                },
                InferTy::Ref {
                    is_mut: m2,
                    inner: i2,
                },
            ) => {
                if m1 != m2 {
                    return Err(format!(
                        "mutability mismatch: expected `{}`, found `{}`",
                        if *m1 { "&mut" } else { "&" },
                        if *m2 { "&mut" } else { "&" }
                    ));
                }
                self.unify(i1, i2)
            }

            (InferTy::Tuple(xs), InferTy::Tuple(ys)) => {
                if xs.len() != ys.len() {
                    return Err(format!(
                        "tuple arity mismatch: expected {} elements, found {}",
                        xs.len(),
                        ys.len()
                    ));
                }
                for (x, y) in xs.iter().zip(ys.iter()) {
                    self.unify(x, y)?;
                }
                Ok(())
            }

            (InferTy::Result { ok: ok1, err: err1 }, InferTy::Result { ok: ok2, err: err2 }) => {
                self.unify(ok1, ok2)?;
                self.unify(err1, err2)
            }

            (InferTy::BTreeMap { key: k1, val: v1 }, InferTy::BTreeMap { key: k2, val: v2 })
            | (InferTy::HashMap { key: k1, val: v1 }, InferTy::HashMap { key: k2, val: v2 }) => {
                self.unify(k1, k2)?;
                self.unify(v1, v2)
            }

            (
                InferTy::MapEntry {
                    key: k1,
                    val: v1,
                    is_btree: b1,
                },
                InferTy::MapEntry {
                    key: k2,
                    val: v2,
                    is_btree: b2,
                },
            ) if b1 == b2 => {
                self.unify(k1, k2)?;
                self.unify(v1, v2)
            }

            (
                InferTy::Struct { id: id1, args: a1 },
                InferTy::Struct { id: id2, args: a2 },
            ) if id1 == id2 && a1.len() == a2.len() => {
                for (x, y) in a1.iter().zip(a2.iter()) {
                    self.unify(x, y)?;
                }
                Ok(())
            }

            (InferTy::Enum { id: id1, args: a1 }, InferTy::Enum { id: id2, args: a2 })
                if id1 == id2 && a1.len() == a2.len() =>
            {
                for (x, y) in a1.iter().zip(a2.iter()) {
                    self.unify(x, y)?;
                }
                Ok(())
            }

            (
                InferTy::DynTrait { id: id1, args: a1 },
                InferTy::DynTrait { id: id2, args: a2 },
            ) if id1 == id2 && a1.len() == a2.len() => {
                for (x, y) in a1.iter().zip(a2.iter()) {
                    self.unify(x, y)?;
                }
                Ok(())
            }

            (
                InferTy::DynFn {
                    kind: k1,
                    params: p1,
                    ret: r1,
                },
                InferTy::DynFn {
                    kind: k2,
                    params: p2,
                    ret: r2,
                },
            ) if k1 == k2 => {
                if p1.len() != p2.len() {
                    return Err(format!(
                        "function arity mismatch: expected {} params, found {}",
                        p1.len(),
                        p2.len()
                    ));
                }
                for (x, y) in p1.iter().zip(p2.iter()) {
                    self.unify(x, y)?;
                }
                self.unify(r1, r2)
            }

            (
                InferTy::ImplFn {
                    kind: k1,
                    params: p1,
                    ret: r1,
                },
                InferTy::ImplFn {
                    kind: k2,
                    params: p2,
                    ret: r2,
                },
            ) if k1 == k2 => {
                if p1.len() != p2.len() {
                    return Err(format!(
                        "function arity mismatch: expected {} params, found {}",
                        p1.len(),
                        p2.len()
                    ));
                }
                for (x, y) in p1.iter().zip(p2.iter()) {
                    self.unify(x, y)?;
                }
                self.unify(r1, r2)
            }

            (
                InferTy::Closure {
                    has_captures: true,
                    ..
                },
                InferTy::FnPtr { .. },
            )
            | (
                InferTy::FnPtr { .. },
                InferTy::Closure {
                    has_captures: true,
                    ..
                },
            ) => Err("closures can only be coerced to `fn` types if they do not capture any variables".to_string()),

            (
                InferTy::FnPtr { params: p1, ret: r1 },
                InferTy::FnPtr { params: p2, ret: r2 },
            )
            | (
                InferTy::Closure {
                    params: p1,
                    ret: r1,
                    has_captures: false,
                    ..
                },
                InferTy::FnPtr { params: p2, ret: r2 },
            )
            | (
                InferTy::FnPtr { params: p1, ret: r1 },
                InferTy::Closure {
                    params: p2,
                    ret: r2,
                    has_captures: false,
                    ..
                },
            )
            | (
                InferTy::FnDef {
                    params: p1,
                    ret: r1,
                    ..
                },
                InferTy::FnPtr { params: p2, ret: r2 },
            )
            | (
                InferTy::FnPtr { params: p1, ret: r1 },
                InferTy::FnDef {
                    params: p2,
                    ret: r2,
                    ..
                },
            )
            | (
                InferTy::BuiltinFnDef {
                    params: p1,
                    ret: r1,
                    ..
                },
                InferTy::FnPtr { params: p2, ret: r2 },
            )
            | (
                InferTy::FnPtr { params: p1, ret: r1 },
                InferTy::BuiltinFnDef {
                    params: p2,
                    ret: r2,
                    ..
                },
            ) => {
                if p1.len() != p2.len() {
                    return Err(format!(
                        "function arity mismatch: expected {} params, found {}",
                        p1.len(),
                        p2.len()
                    ));
                }
                for (x, y) in p1.iter().zip(p2.iter()) {
                    self.unify(x, y)?;
                }
                self.unify(r1, r2)
            }

            (
                InferTy::Closure {
                    id: id1,
                    params: p1,
                    ret: r1,
                    ..
                },
                InferTy::Closure {
                    id: id2,
                    params: p2,
                    ret: r2,
                    ..
                },
            ) if id1 == id2 => {
                if p1.len() != p2.len() {
                    return Err("closure arity mismatch".into());
                }
                for (x, y) in p1.iter().zip(p2.iter()) {
                    self.unify(x, y)?;
                }
                self.unify(r1, r2)
            }

            (
                InferTy::Iterator {
                    item: i1,
                    kind: k1,
                    ..
                },
                InferTy::Iterator {
                    item: i2,
                    kind: k2,
                    ..
                },
            ) if k1 == k2 => self.unify(i1, i2),

            (
                InferTy::ImplIter {
                    id: id1,
                    item: i1,
                    ..
                },
                InferTy::ImplIter {
                    id: id2,
                    item: i2,
                    ..
                },
            ) if id1 == id2 => self.unify(i1, i2),

            _ => Err(format!(
                "type mismatch: expected `{}`, found `{}`",
                format_infer_ty(&a),
                format_infer_ty(&b)
            )),
        }
    }

    /// Defaults unconstrained `IntVar` -> `I32` and `FloatVar` -> `F64`.
    pub fn default_numeric_vars(&mut self) {
        for idx in 0..self.vars.len() {
            match self.vars[idx] {
                VarState::IntUnbound => self.vars[idx] = VarState::Link(InferTy::I32),
                VarState::FloatUnbound => self.vars[idx] = VarState::Link(InferTy::F64),
                _ => {}
            }
        }
    }
}

pub fn substitute_infer_ty(ty: &InferTy, generics: &[InferTy], self_ty: Option<&InferTy>) -> InferTy {
    match ty {
        InferTy::GenericParam { index, .. } => generics
            .get(*index)
            .cloned()
            .unwrap_or_else(|| ty.clone()),
        InferTy::SelfTy => self_ty.cloned().unwrap_or(InferTy::SelfTy),
        InferTy::Slice(t) => InferTy::Slice(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::Array { elem, len } => InferTy::Array {
            elem: Box::new(substitute_infer_ty(elem, generics, self_ty)),
            len: *len,
        },
        InferTy::Ref { is_mut, inner } => InferTy::Ref {
            is_mut: *is_mut,
            inner: Box::new(substitute_infer_ty(inner, generics, self_ty)),
        },
        InferTy::Tuple(elems) => InferTy::Tuple(
            elems
                .iter()
                .map(|e| substitute_infer_ty(e, generics, self_ty))
                .collect(),
        ),
        InferTy::Vec(t) => InferTy::Vec(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::Option(t) => InferTy::Option(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::Result { ok, err } => InferTy::Result {
            ok: Box::new(substitute_infer_ty(ok, generics, self_ty)),
            err: Box::new(substitute_infer_ty(err, generics, self_ty)),
        },
        InferTy::Box(t) => InferTy::Box(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::Rc(t) => InferTy::Rc(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::Weak(t) => InferTy::Weak(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::RefCell(t) => InferTy::RefCell(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::Cell(t) => InferTy::Cell(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::RefGuard { mut_borrow, inner } => InferTy::RefGuard {
            mut_borrow: *mut_borrow,
            inner: Box::new(substitute_infer_ty(inner, generics, self_ty)),
        },
        InferTy::BTreeMap { key, val } => InferTy::BTreeMap {
            key: Box::new(substitute_infer_ty(key, generics, self_ty)),
            val: Box::new(substitute_infer_ty(val, generics, self_ty)),
        },
        InferTy::BTreeSet(t) => {
            InferTy::BTreeSet(Box::new(substitute_infer_ty(t, generics, self_ty)))
        }
        InferTy::HashMap { key, val } => InferTy::HashMap {
            key: Box::new(substitute_infer_ty(key, generics, self_ty)),
            val: Box::new(substitute_infer_ty(val, generics, self_ty)),
        },
        InferTy::HashSet(t) => {
            InferTy::HashSet(Box::new(substitute_infer_ty(t, generics, self_ty)))
        }
        InferTy::MapEntry { key, val, is_btree } => InferTy::MapEntry {
            key: Box::new(substitute_infer_ty(key, generics, self_ty)),
            val: Box::new(substitute_infer_ty(val, generics, self_ty)),
            is_btree: *is_btree,
        },
        InferTy::Range(t) => InferTy::Range(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::RangeInclusive(t) => {
            InferTy::RangeInclusive(Box::new(substitute_infer_ty(t, generics, self_ty)))
        }
        InferTy::Struct { id, args } => InferTy::Struct {
            id: *id,
            args: args
                .iter()
                .map(|a| substitute_infer_ty(a, generics, self_ty))
                .collect(),
        },
        InferTy::Enum { id, args } => InferTy::Enum {
            id: *id,
            args: args
                .iter()
                .map(|a| substitute_infer_ty(a, generics, self_ty))
                .collect(),
        },
        InferTy::DynTrait { id, args } => InferTy::DynTrait {
            id: *id,
            args: args
                .iter()
                .map(|a| substitute_infer_ty(a, generics, self_ty))
                .collect(),
        },
        InferTy::DynFn { kind, params, ret } => InferTy::DynFn {
            kind: *kind,
            params: params
                .iter()
                .map(|p| substitute_infer_ty(p, generics, self_ty))
                .collect(),
            ret: Box::new(substitute_infer_ty(ret, generics, self_ty)),
        },
        InferTy::ImplFn { kind, params, ret } => InferTy::ImplFn {
            kind: *kind,
            params: params
                .iter()
                .map(|p| substitute_infer_ty(p, generics, self_ty))
                .collect(),
            ret: Box::new(substitute_infer_ty(ret, generics, self_ty)),
        },
        InferTy::FnPtr { params, ret } => InferTy::FnPtr {
            params: params
                .iter()
                .map(|p| substitute_infer_ty(p, generics, self_ty))
                .collect(),
            ret: Box::new(substitute_infer_ty(ret, generics, self_ty)),
        },
        InferTy::Closure {
            id,
            params,
            ret,
            kind,
            has_captures,
        } => InferTy::Closure {
            id: *id,
            params: params
                .iter()
                .map(|p| substitute_infer_ty(p, generics, self_ty))
                .collect(),
            ret: Box::new(substitute_infer_ty(ret, generics, self_ty)),
            kind: *kind,
            has_captures: *has_captures,
        },
        InferTy::Iterator {
            item,
            kind,
            double_ended,
        } => InferTy::Iterator {
            item: Box::new(substitute_infer_ty(item, generics, self_ty)),
            kind: kind.clone(),
            double_ended: *double_ended,
        },
        InferTy::ImplIter {
            id,
            item,
            double_ended,
        } => InferTy::ImplIter {
            id: *id,
            item: Box::new(substitute_infer_ty(item, generics, self_ty)),
            double_ended: *double_ended,
        },
        InferTy::Future(t) => InferTy::Future(Box::new(substitute_infer_ty(t, generics, self_ty))),
        InferTy::ImplInto(t) => {
            InferTy::ImplInto(Box::new(substitute_infer_ty(t, generics, self_ty)))
        }
        other => other.clone(),
    }
}

pub fn format_infer_ty(ty: &InferTy) -> String {
    match ty {
        InferTy::TyVar(id) => format!("?T{id}"),
        InferTy::IntVar(_) => "{integer}".to_string(),
        InferTy::FloatVar(_) => "{float}".to_string(),
        InferTy::GenericParam { name, .. } => name.clone(),
        InferTy::SelfTy => "Self".to_string(),
        InferTy::Bool => "bool".to_string(),
        InferTy::Char => "char".to_string(),
        InferTy::I8 => "i8".to_string(),
        InferTy::I16 => "i16".to_string(),
        InferTy::I32 => "i32".to_string(),
        InferTy::I64 => "i64".to_string(),
        InferTy::I128 => "i128".to_string(),
        InferTy::Isize => "isize".to_string(),
        InferTy::U8 => "u8".to_string(),
        InferTy::U16 => "u16".to_string(),
        InferTy::U32 => "u32".to_string(),
        InferTy::U64 => "u64".to_string(),
        InferTy::U128 => "u128".to_string(),
        InferTy::Usize => "usize".to_string(),
        InferTy::F32 => "f32".to_string(),
        InferTy::F64 => "f64".to_string(),
        InferTy::Unit => "()".to_string(),
        InferTy::Never => "!".to_string(),
        InferTy::Str => "str".to_string(),
        InferTy::String => "String".to_string(),
        InferTy::Slice(t) => format!("[{}]", format_infer_ty(t)),
        InferTy::Array { elem, len } => format!("[{}; {len}]", format_infer_ty(elem)),
        InferTy::Ref { is_mut, inner } => {
            if *is_mut {
                format!("&mut {}", format_infer_ty(inner))
            } else {
                format!("&{}", format_infer_ty(inner))
            }
        }
        InferTy::Tuple(elems) => {
            let parts: Vec<String> = elems.iter().map(format_infer_ty).collect();
            format!("({})", parts.join(", "))
        }
        InferTy::Vec(t) => format!("Vec<{}>", format_infer_ty(t)),
        InferTy::Option(t) => format!("Option<{}>", format_infer_ty(t)),
        InferTy::Result { ok, err } => {
            format!("Result<{}, {}>", format_infer_ty(ok), format_infer_ty(err))
        }
        InferTy::Box(t) => format!("Box<{}>", format_infer_ty(t)),
        InferTy::Rc(t) => format!("Rc<{}>", format_infer_ty(t)),
        InferTy::Weak(t) => format!("Weak<{}>", format_infer_ty(t)),
        InferTy::RefCell(t) => format!("RefCell<{}>", format_infer_ty(t)),
        InferTy::Cell(t) => format!("Cell<{}>", format_infer_ty(t)),
        InferTy::RefGuard { mut_borrow: false, inner } => format!("Ref<{}>", format_infer_ty(inner)),
        InferTy::RefGuard { mut_borrow: true, inner } => format!("RefMut<{}>", format_infer_ty(inner)),
        InferTy::BorrowError => "BorrowError".to_string(),
        InferTy::BorrowMutError => "BorrowMutError".to_string(),
        InferTy::BTreeMap { key, val } => {
            format!("BTreeMap<{}, {}>", format_infer_ty(key), format_infer_ty(val))
        }
        InferTy::BTreeSet(t) => format!("BTreeSet<{}>", format_infer_ty(t)),
        InferTy::HashMap { key, val } => {
            format!("HashMap<{}, {}>", format_infer_ty(key), format_infer_ty(val))
        }
        InferTy::HashSet(t) => format!("HashSet<{}>", format_infer_ty(t)),
        InferTy::MapEntry { key, val, .. } => {
            format!("Entry<{}, {}>", format_infer_ty(key), format_infer_ty(val))
        }
        InferTy::Range(t) => format!("Range<{}>", format_infer_ty(t)),
        InferTy::RangeInclusive(t) => format!("RangeInclusive<{}>", format_infer_ty(t)),
        InferTy::Ordering => "Ordering".to_string(),
        InferTy::Cap(c) => c.as_str().to_string(),
        InferTy::TineError => "TineError".to_string(),
        InferTy::JsonValue => "JsonValue".to_string(),
        InferTy::Regex => "Regex".to_string(),
        InferTy::RegexMatch => "Match".to_string(),
        InferTy::Captures => "Captures".to_string(),
        InferTy::DiffLine => "DiffLine".to_string(),
        InferTy::DiffTag => "DiffTag".to_string(),
        InferTy::FmtFormatter => "Formatter".to_string(),
        InferTy::FmtError => "fmt::Error".to_string(),
        InferTy::FmtAlignment => "Alignment".to_string(),
        InferTy::FmtDebugStruct => "DebugStruct".to_string(),
        InferTy::FmtDebugTuple => "DebugTuple".to_string(),
        InferTy::FmtDebugList => "DebugList".to_string(),
        InferTy::FmtDebugSet => "DebugSet".to_string(),
        InferTy::FmtDebugMap => "DebugMap".to_string(),
        InferTy::DynError => "dyn Error + 'static".to_string(),
        InferTy::Struct { id, args } => {
            if args.is_empty() {
                format!("struct#{}", id.0)
            } else {
                let a: Vec<String> = args.iter().map(format_infer_ty).collect();
                format!("struct#{}<{}>", id.0, a.join(", "))
            }
        }
        InferTy::Enum { id, args } => {
            if args.is_empty() {
                format!("enum#{}", id.0)
            } else {
                let a: Vec<String> = args.iter().map(format_infer_ty).collect();
                format!("enum#{}<{}>", id.0, a.join(", "))
            }
        }
        InferTy::DynTrait { id, .. } => format!("dyn trait#{}", id.0),
        InferTy::DynFn { kind, params, ret } => {
            let p: Vec<String> = params.iter().map(format_infer_ty).collect();
            if matches!(**ret, InferTy::Unit) {
                format!("dyn {}({})", kind.trait_name(), p.join(", "))
            } else {
                format!(
                    "dyn {}({}) -> {}",
                    kind.trait_name(),
                    p.join(", "),
                    format_infer_ty(ret)
                )
            }
        }
        InferTy::ImplFn { kind, params, ret } => {
            let p: Vec<String> = params.iter().map(format_infer_ty).collect();
            if matches!(**ret, InferTy::Unit) {
                format!("impl {}({})", kind.trait_name(), p.join(", "))
            } else {
                format!(
                    "impl {}({}) -> {}",
                    kind.trait_name(),
                    p.join(", "),
                    format_infer_ty(ret)
                )
            }
        }
        InferTy::FnDef { params, ret, .. }
        | InferTy::BuiltinFnDef { params, ret, .. }
        | InferTy::FnPtr { params, ret } => {
            let p: Vec<String> = params.iter().map(format_infer_ty).collect();
            format!("fn({}) -> {}", p.join(", "), format_infer_ty(ret))
        }
        InferTy::Closure { params, ret, .. } => {
            let p: Vec<String> = params.iter().map(format_infer_ty).collect();
            format!("|{}| -> {}", p.join(", "), format_infer_ty(ret))
        }
        InferTy::Iterator { item, .. } | InferTy::ImplIter { item, .. } => {
            format!("impl Iterator<Item = {}>", format_infer_ty(item))
        }
        InferTy::Future(t) => format!("impl Future<Output = {}>", format_infer_ty(t)),
        InferTy::ImplInto(t) => format!("impl Into<{}>", format_infer_ty(t)),
        InferTy::Error => "{error}".to_string(),
    }
}

/// Built-in capability & `tine_std` registry parsed once from `generated_caps.rs`.
#[derive(Debug)]
pub struct BuiltinRegistry {
    pub cx_fields: BTreeMap<String, InferTy>,
    pub cap_types: BTreeMap<String, CapTypeInfo>,
    pub free_fns: BTreeMap<String, BuiltinFnSig>,
    pub std_module_fns: BTreeMap<String, BuiltinFnSig>,
    pub tine_error_variants: BTreeSet<String>,
}

#[derive(Debug, Clone)]
pub struct CapTypeInfo {
    pub kind: CapTyKind,
    pub is_capability: bool,
    pub is_enum: bool,
    pub fields: BTreeMap<String, InferTy>,
    pub variants: BTreeMap<String, BTreeMap<String, InferTy>>,
    pub methods: BTreeMap<String, CapMethodSig>,
}

#[derive(Debug, Clone)]
pub struct CapMethodSig {
    pub name: String,
    pub is_async: bool,
    pub receiver: ReceiverKind,
    pub generics: Vec<String>,
    pub param_names: Vec<String>,
    pub params: Vec<InferTy>,
    pub ret_ty: InferTy,
    pub host_method: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BuiltinFnSig {
    pub path: String,
    pub is_async: bool,
    pub generics: Vec<String>,
    pub param_names: Vec<String>,
    pub params: Vec<InferTy>,
    pub ret_ty: InferTy,
}

static BUILTIN_REGISTRY: OnceLock<BuiltinRegistry> = OnceLock::new();

pub fn builtins() -> &'static BuiltinRegistry {
    BUILTIN_REGISTRY.get_or_init(BuiltinRegistry::build)
}

impl BuiltinRegistry {
    fn build() -> Self {
        let mut cx_fields = BTreeMap::new();
        for f in CX_FIELDS {
            cx_fields.insert(f.name.to_string(), parse_cap_ty_str(f.ty, None, &[]));
        }

        let mut cap_types = BTreeMap::new();
        for spec in CAP_TYPES {
            let Some(kind) = CapTyKind::from_name(spec.name) else {
                continue;
            };
            let info = build_cap_type_info(spec, kind);
            cap_types.insert(spec.name.to_string(), info);
        }

        let mut free_fns = BTreeMap::new();
        for f in FREE_CAP_FNS {
            free_fns.insert(f.name.to_string(), build_free_cap_fn(f));
        }

        let mut std_module_fns = BTreeMap::new();
        let mut add_fn =
            |path: &str, generics: &[&str], params: &[&str], ret: &str, is_async: bool| {
                let parsed_params = params
                    .iter()
                    .map(|p| parse_cap_ty_str(p, None, generics))
                    .collect();
                let parsed_ret = parse_cap_ty_str(ret, None, generics);
                std_module_fns.insert(
                    path.to_string(),
                    BuiltinFnSig {
                        path: path.to_string(),
                        is_async,
                        generics: generics.iter().map(|s| (*s).to_string()).collect(),
                        param_names: Vec::new(),
                        params: parsed_params,
                        ret_ty: parsed_ret,
                    },
                );
            };

        // tine_std::json
        add_fn("tine_std::json::parse", &[], &["&str"], "Result<Value>", false);
        add_fn("tine_std::json::to_string", &[], &["&Value"], "String", false);
        add_fn(
            "tine_std::json::to_string_pretty",
            &[],
            &["&Value"],
            "String",
            false,
        );
        add_fn("tine_std::json::to_json", &["T"], &["&T"], "Value", false);
        add_fn(
            "tine_std::json::from_json",
            &["T"],
            &["&Value"],
            "Result<T>",
            false,
        );
        add_fn(
            "tine_std::json::to_json_string",
            &["T"],
            &["&T"],
            "String",
            false,
        );
        add_fn(
            "tine_std::json::from_json_str",
            &["T"],
            &["&str"],
            "Result<T>",
            false,
        );

        // tine_std::diff
        add_fn(
            "tine_std::diff::diff_lines",
            &[],
            &["&str", "&str"],
            "Vec<DiffLine>",
            false,
        );
        add_fn(
            "tine_std::diff::unified_diff",
            &[],
            &["&str", "&str", "&str", "&str"],
            "String",
            false,
        );
        add_fn(
            "tine_std::diff::apply_patch",
            &[],
            &["&str", "&str"],
            "Result<String>",
            false,
        );
        add_fn(
            "tine_std::diff::unified_diff_file",
            &[],
            &["Option<&str>", "Option<&str>", "&str"],
            "String",
            false,
        );
        add_fn(
            "tine_std::diff::unified_diff_bytes",
            &[],
            &["Option<&[u8]>", "Option<&[u8]>", "&str"],
            "String",
            false,
        );

        // tine_std::path
        add_fn("tine_std::path::normalize", &[], &["&str"], "Result<String>", false);
        add_fn(
            "tine_std::path::join",
            &[],
            &["&str", "&str"],
            "Result<String>",
            false,
        );
        add_fn("tine_std::path::parent", &[], &["&str"], "Option<&str>", false);
        add_fn(
            "tine_std::path::parent_dir",
            &[],
            &["&str"],
            "String",
            false,
        );
        add_fn(
            "tine_std::path::file_name",
            &[],
            &["&str"],
            "Option<&str>",
            false,
        );
        add_fn(
            "tine_std::path::extension",
            &[],
            &["&str"],
            "Option<&str>",
            false,
        );
        add_fn(
            "tine_std::path::file_stem",
            &[],
            &["&str"],
            "Option<&str>",
            false,
        );
        add_fn(
            "tine_std::path::glob_match",
            &[],
            &["&str", "&str"],
            "Result<bool>",
            false,
        );

        // tine_std::csv
        add_fn(
            "tine_std::csv::parse",
            &[],
            &["&str"],
            "Result<Vec<Vec<String>>>",
            false,
        );
        add_fn(
            "tine_std::csv::parse_with_headers",
            &[],
            &["&str"],
            "Result<Vec<BTreeMap<String, String>>>",
            false,
        );
        add_fn(
            "tine_std::csv::to_csv",
            &[],
            &["&[Vec<String>]"],
            "Result<String>",
            false,
        );

        // tine_std::hash
        add_fn("tine_std::hash::sha256", &[], &["&[u8]"], "String", false);
        add_fn(
            "tine_std::hash::sha256_str",
            &[],
            &["&str"],
            "String",
            false,
        );
        add_fn("tine_std::hash::blake3", &[], &["&[u8]"], "String", false);
        add_fn(
            "tine_std::hash::blake3_str",
            &[],
            &["&str"],
            "String",
            false,
        );

        // tine_std::cx free functions
        for (name, sig) in &free_fns {
            std_module_fns.insert(format!("tine_std::cx::{name}"), sig.clone());
        }

        let tine_error_variants = [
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
        .map(str::to_string)
        .collect();

        Self {
            cx_fields,
            cap_types,
            free_fns,
            std_module_fns,
            tine_error_variants,
        }
    }
}

fn build_cap_type_info(spec: &CapTypeSpec, kind: CapTyKind) -> CapTypeInfo {
    let self_ty = InferTy::Cap(kind);
    let mut fields = BTreeMap::new();
    for f in spec.fields {
        fields.insert(
            f.name.to_string(),
            parse_cap_ty_str(f.ty, Some(&self_ty), &[]),
        );
    }

    let mut variants = BTreeMap::new();
    for v in spec.variants {
        let mut vfields = BTreeMap::new();
        for f in v.fields {
            vfields.insert(
                f.name.to_string(),
                parse_cap_ty_str(f.ty, Some(&self_ty), &[]),
            );
        }
        variants.insert(v.name.to_string(), vfields);
    }

    let mut methods = BTreeMap::new();
    for m in spec.methods {
        methods.insert(m.name.to_string(), build_cap_method_sig(m, &self_ty));
    }

    CapTypeInfo {
        kind,
        is_capability: spec.is_capability,
        is_enum: spec.is_enum,
        fields,
        variants,
        methods,
    }
}

fn build_cap_method_sig(m: &MethodSpec, self_ty: &InferTy) -> CapMethodSig {
    let params = m
        .params
        .iter()
        .map(|p| parse_cap_ty_str(p.ty, Some(self_ty), m.generics))
        .collect();
    let ret_base = parse_cap_ty_str(m.ret_ty, Some(self_ty), m.generics);
    let ret_ty = if m.is_async {
        InferTy::Future(Box::new(ret_base))
    } else {
        ret_base
    };
    CapMethodSig {
        name: m.name.to_string(),
        is_async: m.is_async,
        receiver: m.receiver,
        generics: m.generics.iter().map(|s| (*s).to_string()).collect(),
        param_names: m.params.iter().map(|p| p.name.to_string()).collect(),
        params,
        ret_ty,
        host_method: m.host_method.map(str::to_string),
    }
}

fn build_free_cap_fn(f: &FreeFnSpec) -> BuiltinFnSig {
    let t_param = InferTy::GenericParam {
        index: 0,
        name: "T".to_string(),
    };
    let output_param = InferTy::GenericParam {
        index: 1,
        name: "Output".to_string(),
    };
    let (generics, params, ret_base) = match f.name {
        "join_all" => (
            vec!["T".to_string(), "Output".to_string()],
            vec![InferTy::Vec(Box::new(t_param))],
            InferTy::Vec(Box::new(output_param)),
        ),
        "join_any" => (
            vec!["T".to_string(), "Output".to_string()],
            vec![InferTy::Vec(Box::new(t_param.clone()))],
            InferTy::Result {
                ok: Box::new(InferTy::Tuple(vec![
                    InferTy::Usize,
                    output_param,
                    InferTy::Vec(Box::new(t_param)),
                ])),
                err: Box::new(InferTy::TineError),
            },
        ),
        _ => (
            f.generics.iter().map(|s| (*s).to_string()).collect(),
            f.params
                .iter()
                .map(|p| parse_cap_ty_str(p.ty, None, f.generics))
                .collect(),
            parse_cap_ty_str(f.ret_ty, None, f.generics),
        ),
    };
    let ret_ty = if f.is_async {
        InferTy::Future(Box::new(ret_base))
    } else {
        ret_base
    };
    BuiltinFnSig {
        path: format!("tine_std::cx::{}", f.name),
        is_async: f.is_async,
        generics,
        param_names: f.params.iter().map(|p| p.name.to_string()).collect(),
        params,
        ret_ty,
    }
}

/// Parses a type string from `generated_caps.rs` or `tine_std` specs into `InferTy`.
pub fn parse_cap_ty_str(raw: &str, self_ty: Option<&InferTy>, generics: &[&str]) -> InferTy {
    let s = raw.trim();
    if s == "()" {
        return InferTy::Unit;
    }
    if s == "Self" {
        return self_ty.cloned().unwrap_or(InferTy::SelfTy);
    }
    if let Some(rest) = s.strip_prefix("impl Into<").and_then(|r| r.strip_suffix('>')) {
        return InferTy::ImplInto(Box::new(parse_cap_ty_str(rest, self_ty, generics)));
    }
    if let Some(rest) = s.strip_prefix("&mut ") {
        return InferTy::Ref {
            is_mut: true,
            inner: Box::new(parse_cap_ty_str(rest, self_ty, generics)),
        };
    }
    if let Some(rest) = s.strip_prefix('&') {
        return InferTy::Ref {
            is_mut: false,
            inner: Box::new(parse_cap_ty_str(rest, self_ty, generics)),
        };
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
        return InferTy::Slice(Box::new(parse_cap_ty_str(inner, self_ty, generics)));
    }
    if let Some(inner) = s.strip_prefix('(').and_then(|r| r.strip_suffix(')')) {
        let parts = split_top_level_type_args(inner);
        return InferTy::Tuple(
            parts
                .into_iter()
                .map(|p| parse_cap_ty_str(&p, self_ty, generics))
                .collect(),
        );
    }
    if let Some((idx, _)) = generics.iter().enumerate().find(|(_, g)| **g == s) {
        return InferTy::GenericParam {
            index: idx,
            name: s.to_string(),
        };
    }
    if let Some(lt_idx) = s.find('<')
        && s.ends_with('>')
    {
        let head = s[..lt_idx].trim();
        let inner = &s[lt_idx + 1..s.len() - 1];
        let args: Vec<InferTy> = split_top_level_type_args(inner)
            .into_iter()
            .map(|a| parse_cap_ty_str(&a, self_ty, generics))
            .collect();
        return match head {
            "Vec" if args.len() == 1 => InferTy::Vec(Box::new(args[0].clone())),
            "Option" if args.len() == 1 => InferTy::Option(Box::new(args[0].clone())),
            "Box" if args.len() == 1 => InferTy::Box(Box::new(args[0].clone())),
            "Result" if args.len() == 1 => InferTy::Result {
                ok: Box::new(args[0].clone()),
                err: Box::new(InferTy::TineError),
            },
            "Result" if args.len() == 2 => InferTy::Result {
                ok: Box::new(args[0].clone()),
                err: Box::new(args[1].clone()),
            },
            "BTreeMap" if args.len() == 2 => InferTy::BTreeMap {
                key: Box::new(args[0].clone()),
                val: Box::new(args[1].clone()),
            },
            "BTreeSet" if args.len() == 1 => InferTy::BTreeSet(Box::new(args[0].clone())),
            "HashMap" if args.len() == 2 => InferTy::HashMap {
                key: Box::new(args[0].clone()),
                val: Box::new(args[1].clone()),
            },
            "HashSet" if args.len() == 1 => InferTy::HashSet(Box::new(args[0].clone())),
            _ => InferTy::Error,
        };
    }

    match s {
        "bool" => InferTy::Bool,
        "char" => InferTy::Char,
        "i8" => InferTy::I8,
        "i16" => InferTy::I16,
        "i32" => InferTy::I32,
        "i64" => InferTy::I64,
        "i128" => InferTy::I128,
        "isize" => InferTy::Isize,
        "u8" => InferTy::U8,
        "u16" => InferTy::U16,
        "u32" => InferTy::U32,
        "u64" => InferTy::U64,
        "u128" => InferTy::U128,
        "usize" => InferTy::Usize,
        "f32" => InferTy::F32,
        "f64" => InferTy::F64,
        "str" => InferTy::Str,
        "String" => InferTy::String,
        "Value" | "JsonValue" => InferTy::JsonValue,
        "TineError" => InferTy::TineError,
        "Regex" => InferTy::Regex,
        "Match" => InferTy::RegexMatch,
        "Captures" => InferTy::Captures,
        "DiffLine" => InferTy::DiffLine,
        "DiffTag" => InferTy::DiffTag,
        "Ordering" => InferTy::Ordering,
        other => {
            if let Some(cap) = CapTyKind::from_name(other) {
                InferTy::Cap(cap)
            } else {
                InferTy::Error
            }
        }
    }
}

fn split_top_level_type_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut depth_angle = 0usize;
    let mut depth_paren = 0usize;
    let mut depth_brack = 0usize;
    let mut start = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => depth_angle += 1,
            '>' => depth_angle = depth_angle.saturating_sub(1),
            '(' => depth_paren += 1,
            ')' => depth_paren = depth_paren.saturating_sub(1),
            '[' => depth_brack += 1,
            ']' => depth_brack = depth_brack.saturating_sub(1),
            ',' if depth_angle == 0 && depth_paren == 0 && depth_brack == 0 => {
                let piece = s[start..idx].trim();
                if !piece.is_empty() {
                    out.push(piece.to_string());
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

/// Checks whether a `CheckedTy` is `Copy`.
pub fn is_checked_ty_copy(
    ty: &CheckedTy,
    structs: &[crate::hir::CheckedStruct],
    enums: &[crate::hir::CheckedEnum],
) -> bool {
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
        | CheckedTy::FmtError
        | CheckedTy::FmtAlignment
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
