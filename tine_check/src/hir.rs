use serde::{Deserialize, Serialize};
use tine_syntax::Span;
use tine_syntax::ast::{BinOp, UnaryOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct StructId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct EnumId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct TraitId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct FnId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ClosureId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ConstId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct VarId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub struct VtableId(pub usize);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum DeriveKind {
    Copy,
    Clone,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
}

impl DeriveKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name.rsplit("::").next().unwrap_or(name).trim() {
            "Copy" => Some(Self::Copy),
            "Clone" => Some(Self::Clone),
            "Debug" => Some(Self::Debug),
            "PartialEq" => Some(Self::PartialEq),
            "Eq" => Some(Self::Eq),
            "PartialOrd" => Some(Self::PartialOrd),
            "Ord" => Some(Self::Ord),
            "Hash" => Some(Self::Hash),
            "Default" => Some(Self::Default),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum CapTyKind {
    Cx,
    Dir,
    FileCap,
    Agents,
    Judge,
    Exec,
    Transcript,
    Clock,
    Rand,
    Vc,
    VcRepo,
    VcTree,
    Task,
    AgentHandle,
    Report,
    Verdicts,
    Verdict,
    ExecResult,
    Metadata,
    DirEntry,
    VcDirEntry,
    VcMetadata,
    SearchHit,
    LogEntry,
    BlameLine,
    Diagnostic,
    VcEdit,
    CommitReq,
    RevisionRef,
    CheckRun,
    SubmitStatus,
    ChangeStatus,
    Grant,
}

impl CapTyKind {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "Cx" => Some(Self::Cx),
            "Dir" => Some(Self::Dir),
            "FileCap" => Some(Self::FileCap),
            "Agents" => Some(Self::Agents),
            "Judge" => Some(Self::Judge),
            "Exec" => Some(Self::Exec),
            "Transcript" => Some(Self::Transcript),
            "Clock" => Some(Self::Clock),
            "Rand" => Some(Self::Rand),
            "Vc" => Some(Self::Vc),
            "VcRepo" => Some(Self::VcRepo),
            "VcTree" => Some(Self::VcTree),
            "Task" => Some(Self::Task),
            "AgentHandle" => Some(Self::AgentHandle),
            "Report" => Some(Self::Report),
            "Verdicts" => Some(Self::Verdicts),
            "Verdict" => Some(Self::Verdict),
            "ExecResult" => Some(Self::ExecResult),
            "Metadata" => Some(Self::Metadata),
            "DirEntry" => Some(Self::DirEntry),
            "VcDirEntry" => Some(Self::VcDirEntry),
            "VcMetadata" => Some(Self::VcMetadata),
            "SearchHit" => Some(Self::SearchHit),
            "LogEntry" => Some(Self::LogEntry),
            "BlameLine" => Some(Self::BlameLine),
            "Diagnostic" => Some(Self::Diagnostic),
            "VcEdit" => Some(Self::VcEdit),
            "CommitReq" => Some(Self::CommitReq),
            "RevisionRef" => Some(Self::RevisionRef),
            "CheckRun" => Some(Self::CheckRun),
            "SubmitStatus" => Some(Self::SubmitStatus),
            "ChangeStatus" => Some(Self::ChangeStatus),
            "Grant" => Some(Self::Grant),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cx => "Cx",
            Self::Dir => "Dir",
            Self::FileCap => "FileCap",
            Self::Agents => "Agents",
            Self::Judge => "Judge",
            Self::Exec => "Exec",
            Self::Transcript => "Transcript",
            Self::Clock => "Clock",
            Self::Rand => "Rand",
            Self::Vc => "Vc",
            Self::VcRepo => "VcRepo",
            Self::VcTree => "VcTree",
            Self::Task => "Task",
            Self::AgentHandle => "AgentHandle",
            Self::Report => "Report",
            Self::Verdicts => "Verdicts",
            Self::Verdict => "Verdict",
            Self::ExecResult => "ExecResult",
            Self::Metadata => "Metadata",
            Self::DirEntry => "DirEntry",
            Self::VcDirEntry => "VcDirEntry",
            Self::VcMetadata => "VcMetadata",
            Self::SearchHit => "SearchHit",
            Self::LogEntry => "LogEntry",
            Self::BlameLine => "BlameLine",
            Self::Diagnostic => "Diagnostic",
            Self::VcEdit => "VcEdit",
            Self::CommitReq => "CommitReq",
            Self::RevisionRef => "RevisionRef",
            Self::CheckRun => "CheckRun",
            Self::SubmitStatus => "SubmitStatus",
            Self::ChangeStatus => "ChangeStatus",
            Self::Grant => "Grant",
        }
    }

    /// Returns `true` for live capability handles that cannot cross pure/fastpath boundaries.
    pub fn is_capability_handle(self) -> bool {
        matches!(
            self,
            Self::Cx
                | Self::Dir
                | Self::FileCap
                | Self::Agents
                | Self::Judge
                | Self::Exec
                | Self::Transcript
                | Self::Clock
                | Self::Rand
                | Self::Vc
                | Self::VcRepo
                | Self::VcTree
                | Self::AgentHandle
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum IterKind {
    SliceIter,
    SliceIterMut,
    VecIntoIter,
    ArrayIntoIter,
    StrChars,
    StrBytes,
    StrLines,
    StrSplit,
    StrSplitWhitespace,
    MapIter,
    MapIterMut,
    MapIntoIter,
    MapKeys,
    MapValues,
    MapValuesMut,
    MapIntoKeys,
    MapIntoValues,
    SetIter,
    SetIntoIter,
    OptionIter,
    OptionIntoIter,
    Range,
    RangeInclusive,
    Map,
    Filter,
    FilterMap,
    FlatMap,
    Flatten,
    Enumerate,
    Zip,
    Chain,
    Take,
    Skip,
    Rev,
    Peekable,
    Copied,
    Cloned,
    Inspect,
    OpaqueFnIter,
    Once,
    Repeat,
    Empty,
    FromFn,
    Successors,
    UserIter,
}

/// Concrete, monomorphized type in [`CheckedProgram`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum CheckedTy {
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
    Slice(Box<CheckedTy>),
    Array {
        elem: Box<CheckedTy>,
        len: usize,
    },
    Ref {
        is_mut: bool,
        inner: Box<CheckedTy>,
    },
    Tuple(Vec<CheckedTy>),
    Vec(Box<CheckedTy>),
    Option(Box<CheckedTy>),
    Result {
        ok: Box<CheckedTy>,
        err: Box<CheckedTy>,
    },
    Box(Box<CheckedTy>),
    BTreeMap {
        key: Box<CheckedTy>,
        val: Box<CheckedTy>,
    },
    BTreeSet(Box<CheckedTy>),
    HashMap {
        key: Box<CheckedTy>,
        val: Box<CheckedTy>,
    },
    HashSet(Box<CheckedTy>),
    MapEntry {
        key: Box<CheckedTy>,
        val: Box<CheckedTy>,
        is_btree: bool,
    },
    Range(Box<CheckedTy>),
    RangeInclusive(Box<CheckedTy>),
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
    Rc(Box<CheckedTy>),
    Weak(Box<CheckedTy>),
    RefCell(Box<CheckedTy>),
    Cell(Box<CheckedTy>),
    RefGuard {
        mut_borrow: bool,
        inner: Box<CheckedTy>,
    },
    BorrowError,
    BorrowMutError,
    Struct(StructId),
    Enum(EnumId),
    DynTrait(TraitId),
    FnPtr {
        params: Vec<CheckedTy>,
        ret: Box<CheckedTy>,
    },
    Closure {
        id: ClosureId,
        params: Vec<CheckedTy>,
        ret: Box<CheckedTy>,
    },
    Iterator {
        item: Box<CheckedTy>,
        kind: IterKind,
    },
    Future(Box<CheckedTy>),
    OpaqueParam {
        name: String,
        is_copy: bool,
    },
}

impl CheckedTy {
    pub fn contains_ref(&self) -> bool {
        match self {
            CheckedTy::Ref { .. } | CheckedTy::RefGuard { .. } => true,
            CheckedTy::Slice(inner)
            | CheckedTy::Array { elem: inner, .. }
            | CheckedTy::Vec(inner)
            | CheckedTy::Option(inner)
            | CheckedTy::Box(inner)
            | CheckedTy::BTreeSet(inner)
            | CheckedTy::HashSet(inner)
            | CheckedTy::Range(inner)
            | CheckedTy::RangeInclusive(inner)
            | CheckedTy::Future(inner) => inner.contains_ref(),
            CheckedTy::Result { ok, err } => ok.contains_ref() || err.contains_ref(),
            CheckedTy::BTreeMap { key, val }
            | CheckedTy::HashMap { key, val }
            | CheckedTy::MapEntry { key, val, .. } => key.contains_ref() || val.contains_ref(),
            CheckedTy::Tuple(elems) => elems.iter().any(CheckedTy::contains_ref),
            CheckedTy::Iterator { item, .. } => item.contains_ref(),
            _ => false,
        }
    }

    pub fn contains_cap_handle(&self) -> bool {
        match self {
            CheckedTy::Cap(c) => c.is_capability_handle(),
            CheckedTy::Slice(inner)
            | CheckedTy::Array { elem: inner, .. }
            | CheckedTy::Ref { inner, .. }
            | CheckedTy::Vec(inner)
            | CheckedTy::Option(inner)
            | CheckedTy::Box(inner)
            | CheckedTy::BTreeSet(inner)
            | CheckedTy::HashSet(inner)
            | CheckedTy::Range(inner)
            | CheckedTy::RangeInclusive(inner)
            | CheckedTy::Future(inner) => inner.contains_cap_handle(),
            CheckedTy::Result { ok, err } => ok.contains_cap_handle() || err.contains_cap_handle(),
            CheckedTy::BTreeMap { key, val }
            | CheckedTy::HashMap { key, val }
            | CheckedTy::MapEntry { key, val, .. } => {
                key.contains_cap_handle() || val.contains_cap_handle()
            }
            CheckedTy::Tuple(elems) => elems.iter().any(CheckedTy::contains_cap_handle),
            CheckedTy::Rc(inner)
            | CheckedTy::Weak(inner)
            | CheckedTy::RefCell(inner)
            | CheckedTy::Cell(inner)
            | CheckedTy::RefGuard { inner, .. } => inner.contains_cap_handle(),
            CheckedTy::Iterator { item, .. } => item.contains_cap_handle(),
            CheckedTy::FnPtr { params, ret } | CheckedTy::Closure { params, ret, .. } => {
                params.iter().any(CheckedTy::contains_cap_handle) || ret.contains_cap_handle()
            }
            _ => false,
        }
    }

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
        )
    }

    pub fn is_signed_integer(&self) -> bool {
        matches!(
            self,
            Self::I8 | Self::I16 | Self::I32 | Self::I64 | Self::I128 | Self::Isize
        )
    }

    pub fn is_numeric(&self) -> bool {
        self.is_integer() || matches!(self, Self::F32 | Self::F64)
    }
}

/// Monomorphized, type-checked, borrow-checked Tine program ready for `tine_bc`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedProgram {
    pub structs: Vec<CheckedStruct>,
    pub enums: Vec<CheckedEnum>,
    pub traits: Vec<CheckedTrait>,
    pub vtables: Vec<CheckedVtable>,
    pub functions: Vec<CheckedFn>,
    pub closures: Vec<CheckedClosure>,
    pub consts: Vec<CheckedConst>,
    pub entry_fn: Option<FnId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedStruct {
    pub id: StructId,
    pub name: String,
    pub kind: CheckedStructKind,
    pub derives: Vec<DeriveKind>,
    pub is_copy: bool,
    pub display_fn: Option<FnId>,
    pub debug_fn: Option<FnId>,
    pub error_source_fn: Option<FnId>,
    pub iter_next_fn: Option<FnId>,
    pub iter_next_back_fn: Option<FnId>,
    pub iter_len_fn: Option<FnId>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CheckedStructKind {
    Named(Vec<CheckedField>),
    Tuple(Vec<CheckedTy>),
    Unit,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedField {
    pub name: String,
    pub ty: CheckedTy,
    pub is_pub: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedEnum {
    pub id: EnumId,
    pub name: String,
    pub variants: Vec<CheckedVariant>,
    pub derives: Vec<DeriveKind>,
    pub is_copy: bool,
    pub display_fn: Option<FnId>,
    pub debug_fn: Option<FnId>,
    pub error_source_fn: Option<FnId>,
    pub iter_next_fn: Option<FnId>,
    pub iter_next_back_fn: Option<FnId>,
    pub iter_len_fn: Option<FnId>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedVariant {
    pub name: String,
    pub kind: CheckedStructKind,
    pub discriminant: Option<i64>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedTrait {
    pub id: TraitId,
    pub name: String,
    pub methods: Vec<CheckedTraitMethodSig>,
    pub is_object_safe: bool,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedTraitMethodSig {
    pub name: String,
    pub receiver: MethodReceiverKind,
    pub params: Vec<CheckedTy>,
    pub ret_ty: CheckedTy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedVtable {
    pub id: VtableId,
    pub trait_id: TraitId,
    pub concrete_ty: CheckedTy,
    pub methods: Vec<FnId>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedConst {
    pub id: ConstId,
    pub name: String,
    pub ty: CheckedTy,
    pub value: CheckedExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedFn {
    pub id: FnId,
    pub name: String,
    pub is_pub: bool,
    pub is_async: bool,
    pub is_pure_fastpath_eligible: bool,
    pub params: Vec<CheckedParam>,
    pub ret_ty: CheckedTy,
    pub locals: Vec<CheckedLocal>,
    pub body: CheckedBlock,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedParam {
    pub var_id: VarId,
    pub name: String,
    pub ty: CheckedTy,
    pub is_mut: bool,
    pub pat: CheckedPat,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedLocal {
    pub id: VarId,
    pub name: String,
    pub ty: CheckedTy,
    pub is_mut: bool,
    pub span: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ClosureKind {
    Fn,
    FnMut,
    FnOnce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CaptureMode {
    ByRef,
    ByRefMut,
    ByValue,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedCapture {
    pub outer_var: VarId,
    pub inner_var: VarId,
    pub name: String,
    pub ty: CheckedTy,
    pub mode: CaptureMode,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedClosure {
    pub id: ClosureId,
    pub kind: ClosureKind,
    pub is_move: bool,
    pub is_async: bool,
    pub captures: Vec<CheckedCapture>,
    pub params: Vec<CheckedParam>,
    pub ret_ty: CheckedTy,
    pub locals: Vec<CheckedLocal>,
    pub body: CheckedExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedBlock {
    pub label: Option<String>,
    pub stmts: Vec<CheckedStmt>,
    pub tail_expr: Option<Box<CheckedExpr>>,
    pub ty: CheckedTy,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum CheckedStmt {
    Let(CheckedLetStmt),
    Expr { expr: CheckedExpr, has_semi: bool },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedLetStmt {
    pub pat: CheckedPat,
    pub ty: CheckedTy,
    pub init: Option<CheckedExpr>,
    pub else_branch: Option<CheckedBlock>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedExpr {
    pub kind: CheckedExprKind,
    pub ty: CheckedTy,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CheckedLit {
    Bool(bool),
    Char(char),
    Int { val: i128, ty: CheckedTy },
    UInt(u128),
    Float(f64),
    Float32(f32),
    Str(String),
    Byte(u8),
    ByteStr(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MethodReceiverKind {
    None,
    Value,
    Ref,
    RefMut,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MethodTarget {
    Fn(FnId),
    TraitDyn {
        trait_id: TraitId,
        method_idx: usize,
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
        type_args: Vec<CheckedTy>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BuiltinVariantKind {
    OptionSome,
    OptionNone,
    ResultOk,
    ResultErr,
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
    DiffTagEqual,
    DiffTagDelete,
    DiffTagInsert,
    OrderingLess,
    OrderingEqual,
    OrderingGreater,
    FmtAlignmentLeft,
    FmtAlignmentRight,
    FmtAlignmentCenter,
    FmtError,
    TineError(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndexKind {
    Vec,
    Slice,
    Array,
    JsonKey,
    JsonIndex,
    MapKey,
    StrRange,
    SliceRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnsizeKind {
    BoxToDyn { vtable_id: VtableId },
    ArrayToSlice,
    DerefStr,
    DerefSlice,
    RefMutToRef,
    ToDynError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TryKind {
    Result {
        convert_err_from: bool,
        from_fn: Option<FnId>,
    },
    Option,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FormatMacroKind {
    Println,
    Eprintln,
    Print,
    Format,
    Write,
    Writeln,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PanicKind {
    Panic,
    Unreachable,
    Todo,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FormatMode {
    Display,
    Debug,
    DebugPretty,
    LowerHex,
    UpperHex,
    Binary,
    Octal,
    LowerExp,
    UpperExp,
    Pointer,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FormatSpec {
    pub mode: FormatMode,
    pub raw_spec: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FormatSegment {
    Literal(String),
    Placeholder { arg_index: usize, spec: FormatSpec },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckedFormatTemplate {
    pub raw: String,
    pub segments: Vec<FormatSegment>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedFormatArg {
    pub name: Option<String>,
    pub expr: CheckedExpr,
    pub is_captured: bool,
    pub spec: FormatSpec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CheckedExprKind {
    Lit(CheckedLit),
    Var(VarId),
    Const(ConstId),
    FnRef(FnId),
    BuiltinFnRef {
        path: String,
        type_args: Vec<CheckedTy>,
    },
    Tuple(Vec<CheckedExpr>),
    Array(Vec<CheckedExpr>),
    ArrayRepeat {
        value: Box<CheckedExpr>,
        count: usize,
    },
    StructLit {
        struct_id: StructId,
        fields: Vec<(usize, CheckedExpr)>,
        rest: Option<Box<CheckedExpr>>,
    },
    CapStructLit {
        cap_type: CapTyKind,
        fields: Vec<(String, CheckedExpr)>,
    },
    EnumVariantLit {
        enum_id: EnumId,
        variant_idx: usize,
        fields: Vec<(usize, CheckedExpr)>,
    },
    BuiltinVariantLit {
        kind: BuiltinVariantKind,
        fields: Vec<(Option<String>, CheckedExpr)>,
    },
    Field {
        base: Box<CheckedExpr>,
        field_name: String,
        field_idx: Option<usize>,
    },
    Index {
        base: Box<CheckedExpr>,
        index: Box<CheckedExpr>,
        kind: IndexKind,
    },
    Unary {
        op: UnaryOp,
        expr: Box<CheckedExpr>,
    },
    Ref {
        is_mut: bool,
        expr: Box<CheckedExpr>,
    },
    AutoRef {
        is_mut: bool,
        expr: Box<CheckedExpr>,
    },
    AutoDeref(Box<CheckedExpr>),
    Unsize {
        expr: Box<CheckedExpr>,
        kind: UnsizeKind,
    },
    Binary {
        op: BinOp,
        lhs: Box<CheckedExpr>,
        rhs: Box<CheckedExpr>,
    },
    Assign {
        target: Box<CheckedExpr>,
        op: Option<BinOp>,
        value: Box<CheckedExpr>,
    },
    Cast {
        expr: Box<CheckedExpr>,
        target_ty: CheckedTy,
    },
    Try {
        expr: Box<CheckedExpr>,
        kind: TryKind,
    },
    Await(Box<CheckedExpr>),
    CallFn {
        fn_id: FnId,
        args: Vec<CheckedExpr>,
    },
    CallBuiltin {
        path: String,
        args: Vec<CheckedExpr>,
        type_args: Vec<CheckedTy>,
    },
    CallMethod {
        receiver: Box<CheckedExpr>,
        receiver_kind: MethodReceiverKind,
        target: MethodTarget,
        args: Vec<CheckedExpr>,
    },
    CallClosure {
        callee: Box<CheckedExpr>,
        args: Vec<CheckedExpr>,
    },
    Closure(ClosureId),
    AsyncBlock(ClosureId),
    Range {
        start: Option<Box<CheckedExpr>>,
        end: Option<Box<CheckedExpr>>,
        inclusive: bool,
    },
    Block(CheckedBlock),
    If {
        cond: Box<CheckedExpr>,
        then_branch: CheckedBlock,
        else_branch: Option<Box<CheckedExpr>>,
    },
    IfLet {
        pat: CheckedPat,
        scrutinee: Box<CheckedExpr>,
        then_branch: CheckedBlock,
        else_branch: Option<Box<CheckedExpr>>,
    },
    Let {
        pat: CheckedPat,
        scrutinee: Box<CheckedExpr>,
    },
    Match {
        scrutinee: Box<CheckedExpr>,
        arms: Vec<CheckedMatchArm>,
    },
    Loop {
        label: Option<String>,
        body: CheckedBlock,
    },
    While {
        label: Option<String>,
        cond: Box<CheckedExpr>,
        body: CheckedBlock,
    },
    WhileLet {
        label: Option<String>,
        pat: CheckedPat,
        scrutinee: Box<CheckedExpr>,
        body: CheckedBlock,
    },
    For {
        label: Option<String>,
        pat: CheckedPat,
        iter: Box<CheckedExpr>,
        body: CheckedBlock,
    },
    Break {
        label: Option<String>,
        value: Option<Box<CheckedExpr>>,
    },
    Continue {
        label: Option<String>,
    },
    Return {
        value: Option<Box<CheckedExpr>>,
    },
    VecLit(Vec<CheckedExpr>),
    VecRepeat {
        value: Box<CheckedExpr>,
        count: Box<CheckedExpr>,
    },
    Matches {
        expr: Box<CheckedExpr>,
        pat: CheckedPat,
        guard: Option<Box<CheckedExpr>>,
    },
    FormatCall {
        kind: FormatMacroKind,
        writer: Option<Box<CheckedExpr>>,
        template: CheckedFormatTemplate,
        args: Vec<CheckedFormatArg>,
    },
    Assert {
        cond: Box<CheckedExpr>,
        message: Option<(CheckedFormatTemplate, Vec<CheckedFormatArg>)>,
    },
    AssertEq {
        negate: bool,
        left: Box<CheckedExpr>,
        right: Box<CheckedExpr>,
        message: Option<(CheckedFormatTemplate, Vec<CheckedFormatArg>)>,
    },
    AssertMatches {
        expr: Box<CheckedExpr>,
        pat: CheckedPat,
        guard: Option<Box<CheckedExpr>>,
        pat_text: String,
        message: Option<(CheckedFormatTemplate, Vec<CheckedFormatArg>)>,
    },
    Panic {
        kind: PanicKind,
        message: Option<(CheckedFormatTemplate, Vec<CheckedFormatArg>)>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedMatchArm {
    pub pat: CheckedPat,
    pub guard: Option<CheckedExpr>,
    pub body: CheckedExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckedPat {
    pub kind: CheckedPatKind,
    pub ty: CheckedTy,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CheckedPatKind {
    Wildcard,
    Binding {
        var_id: VarId,
        name: String,
        is_mut: bool,
        by_ref: Option<bool>, // None = by value, Some(false) = ref, Some(true) = ref mut
        subpat: Option<Box<CheckedPat>>,
    },
    Lit {
        lit: CheckedLit,
    },
    Tuple(Vec<CheckedPat>),
    Slice(Vec<CheckedPat>),
    Struct {
        struct_id: StructId,
        fields: Vec<(usize, CheckedPat)>,
        has_rest: bool,
    },
    CapStruct {
        cap_type: CapTyKind,
        fields: Vec<(String, CheckedPat)>,
        has_rest: bool,
    },
    EnumVariant {
        enum_id: EnumId,
        variant_idx: usize,
        fields: Vec<(usize, CheckedPat)>,
        has_rest: bool,
    },
    BuiltinVariant {
        kind: BuiltinVariantKind,
        fields: Vec<(Option<String>, CheckedPat)>,
        has_rest: bool,
    },
    Or(Vec<CheckedPat>),
    Rest,
    Range {
        start: Option<Box<CheckedPat>>,
        end: Option<Box<CheckedPat>>,
        inclusive: bool,
    },
    Ref {
        is_mut: bool,
        pat: Box<CheckedPat>,
    },
}
