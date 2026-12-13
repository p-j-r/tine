use serde::{Deserialize, Serialize};
use tine_check::hir::{
    BuiltinVariantKind, CapTyKind, CaptureMode, CheckedFormatTemplate, CheckedLit, CheckedTy,
    FormatSpec, IndexKind, IterKind, MethodReceiverKind, PanicKind,
};
use tine_syntax::ast::{BinOp, UnaryOp};

/// Virtual register index within a [`crate::module::BcFunction`] frame.
pub type Reg = u16;

/// Function index within [`crate::module::BcModule::functions`].
pub type FnIdx = u32;

/// Primitive / scalar type tag carried on typed arithmetic, unary, literal, and cast opcodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ScalarTy {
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
    String,
    Str,
}

impl ScalarTy {
    /// Converts a monomorphized [`CheckedTy`] into a [`ScalarTy`] if it is a scalar or string type.
    /// Both `CheckedTy::Str` and `&str` / `&mut str` map to [`ScalarTy::Str`].
    pub fn from_checked_ty(ty: &CheckedTy) -> Option<Self> {
        match ty {
            CheckedTy::Bool => Some(Self::Bool),
            CheckedTy::Char => Some(Self::Char),
            CheckedTy::I8 => Some(Self::I8),
            CheckedTy::I16 => Some(Self::I16),
            CheckedTy::I32 => Some(Self::I32),
            CheckedTy::I64 => Some(Self::I64),
            CheckedTy::I128 => Some(Self::I128),
            CheckedTy::Isize => Some(Self::Isize),
            CheckedTy::U8 => Some(Self::U8),
            CheckedTy::U16 => Some(Self::U16),
            CheckedTy::U32 => Some(Self::U32),
            CheckedTy::U64 => Some(Self::U64),
            CheckedTy::U128 => Some(Self::U128),
            CheckedTy::Usize => Some(Self::Usize),
            CheckedTy::F32 => Some(Self::F32),
            CheckedTy::F64 => Some(Self::F64),
            CheckedTy::String => Some(Self::String),
            CheckedTy::Str => Some(Self::Str),
            CheckedTy::Ref { inner, .. } if matches!(inner.as_ref(), CheckedTy::Str) => {
                Some(Self::Str)
            }
            _ => None,
        }
    }

    /// Returns `true` for integer scalar types.
    pub fn is_integer(self) -> bool {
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

    /// Returns `true` for numeric scalar types (all integer variants plus `F32` / `F64`).
    pub fn is_numeric(self) -> bool {
        self.is_integer() || matches!(self, Self::F32 | Self::F64)
    }
}

/// Non-`dyn` unsizing / reference coercion kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum UnsizeRefKind {
    ArrayToSlice,
    DerefStr,
    DerefSlice,
    RefMutToRef,
}

/// Built-in companion struct kind constructed by [`Op::MakeCapStruct`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CapStructKind {
    Cap(CapTyKind),
    RegexMatch,
}

/// Bytecode instruction for the Tine register VM.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Op {
    // ── Constants & moves ───────────────────────────────────────────────
    LoadUnit {
        dst: Reg,
    },
    LoadBool {
        dst: Reg,
        val: bool,
    },
    LoadChar {
        dst: Reg,
        val: char,
    },
    LoadInt {
        dst: Reg,
        val: i128,
        ty: ScalarTy,
    },
    LoadU128 {
        dst: Reg,
        val: u128,
    },
    LoadFloat {
        dst: Reg,
        bits: u64,
    },
    LoadF32 {
        dst: Reg,
        bits: u32,
    },
    LoadStr {
        dst: Reg,
        pool_idx: u32,
    },
    LoadBytes {
        dst: Reg,
        pool_idx: u32,
    },
    LoadFn {
        dst: Reg,
        fn_idx: FnIdx,
    },
    LoadConst {
        dst: Reg,
        const_idx: u32,
    },
    Move {
        dst: Reg,
        src: Reg,
    },
    Copy {
        dst: Reg,
        src: Reg,
    },
    CloneVal {
        dst: Reg,
        src: Reg,
    },

    // ── Aggregates & variants ───────────────────────────────────────────
    MakeTuple {
        dst: Reg,
        elems: Vec<Reg>,
    },
    MakeArray {
        dst: Reg,
        elems: Vec<Reg>,
    },
    MakeArrayRepeat {
        dst: Reg,
        val: Reg,
        count: usize,
    },
    MakeVec {
        dst: Reg,
        elems: Vec<Reg>,
    },
    MakeVecRepeat {
        dst: Reg,
        val: Reg,
        count: Reg,
    },
    MakeStruct {
        dst: Reg,
        struct_id: u32,
        fields: Vec<Reg>,
    },
    MakeCapStruct {
        dst: Reg,
        kind: CapStructKind,
        fields: Vec<(String, Reg)>,
    },
    MakeEnum {
        dst: Reg,
        enum_id: u32,
        variant_idx: usize,
        fields: Vec<Reg>,
    },
    MakeBuiltinVariant {
        dst: Reg,
        kind: BuiltinVariantKind,
        fields: Vec<(Option<String>, Reg)>,
    },
    MakeRange {
        dst: Reg,
        start: Option<Reg>,
        end: Option<Reg>,
        inclusive: bool,
    },
    MakeClosure {
        dst: Reg,
        fn_idx: FnIdx,
        captures: Vec<(Reg, CaptureMode)>,
    },
    BoxNew {
        dst: Reg,
        val: Reg,
    },
    BoxToDyn {
        dst: Reg,
        boxed_val: Reg,
        vtable_id: u32,
    },
    UnsizeRef {
        dst: Reg,
        src: Reg,
        kind: UnsizeRefKind,
    },

    // ── Place / Reference / Indexing / Deref ────────────────────────────
    RefLocal {
        dst: Reg,
        src: Reg,
        is_mut: bool,
    },
    RefField {
        dst: Reg,
        base: Reg,
        field_idx: Option<usize>,
        field_name: String,
        is_mut: bool,
    },
    RefIndex {
        dst: Reg,
        base: Reg,
        idx: Reg,
        kind: IndexKind,
        is_mut: bool,
    },
    RefVariantField {
        dst: Reg,
        src: Reg,
        field_idx: usize,
        is_mut: bool,
    },
    RefBuiltinField {
        dst: Reg,
        src: Reg,
        field_idx: usize,
        field_name: Option<String>,
        is_mut: bool,
    },
    RefDeref {
        dst: Reg,
        ptr_reg: Reg,
        is_mut: bool,
    },
    DerefRead {
        dst: Reg,
        ptr_reg: Reg,
    },
    DerefWrite {
        ptr_reg: Reg,
        val: Reg,
    },
    ReadField {
        dst: Reg,
        base: Reg,
        field_idx: Option<usize>,
        field_name: String,
    },
    WriteField {
        base: Reg,
        field_idx: Option<usize>,
        field_name: String,
        val: Reg,
    },
    ReadIndex {
        dst: Reg,
        base: Reg,
        idx: Reg,
        kind: IndexKind,
    },
    WriteIndex {
        base: Reg,
        idx: Reg,
        kind: IndexKind,
        val: Reg,
    },
    Assign {
        dst: Reg,
        src: Reg,
    },

    // ── Operators & casts ───────────────────────────────────────────────
    Unary {
        dst: Reg,
        op: UnaryOp,
        src: Reg,
        ty: ScalarTy,
    },
    Binary {
        dst: Reg,
        op: BinOp,
        lhs: Reg,
        rhs: Reg,
        ty: ScalarTy,
    },
    CmpVal {
        dst: Reg,
        op: BinOp,
        lhs: Reg,
        rhs: Reg,
    },
    Cast {
        dst: Reg,
        src: Reg,
        from: ScalarTy,
        to: ScalarTy,
    },
    EnumDiscriminant {
        dst: Reg,
        src: Reg,
    },

    // ── Control flow & pattern inspection ───────────────────────────────
    Jump(u32),
    JumpIfFalse {
        cond: Reg,
        target: u32,
    },
    JumpIfTrue {
        cond: Reg,
        target: u32,
    },
    Return(Reg),
    TestBuiltinVariant {
        dst_bool: Reg,
        src: Reg,
        kind: BuiltinVariantKind,
    },
    GetBuiltinField {
        dst: Reg,
        src: Reg,
        field_idx: usize,
        field_name: Option<String>,
    },
    TestEnumVariant {
        dst_bool: Reg,
        src: Reg,
        enum_id: u32,
        variant_idx: usize,
    },
    GetVariantField {
        dst: Reg,
        src: Reg,
        field_idx: usize,
    },
    GetTupleField {
        dst: Reg,
        src: Reg,
        idx: usize,
    },
    GetStructField {
        dst: Reg,
        src: Reg,
        field_idx: usize,
    },
    GetCapField {
        dst: Reg,
        src: Reg,
        field_name: String,
    },
    SliceLen {
        dst_usize: Reg,
        src: Reg,
    },
    SliceGet {
        dst: Reg,
        src: Reg,
        idx: usize,
    },
    EqConst {
        dst_bool: Reg,
        src: Reg,
        lit: CheckedLit,
    },
    RangeContains {
        dst_bool: Reg,
        start: Option<Reg>,
        end: Option<Reg>,
        inclusive: bool,
        val: Reg,
    },

    // ── Calls ───────────────────────────────────────────────────────────
    Call {
        dst: Reg,
        fn_idx: FnIdx,
        args: Vec<Reg>,
    },
    CallClosure {
        dst: Reg,
        closure: Reg,
        args: Vec<Reg>,
    },
    CallDyn {
        dst: Reg,
        dyn_obj: Reg,
        method_idx: usize,
        args: Vec<Reg>,
    },
    CallBuiltin {
        dst: Reg,
        path: String,
        type_args: Vec<CheckedTy>,
        args: Vec<Reg>,
    },
    CallMethod {
        dst: Reg,
        receiver: Reg,
        receiver_kind: MethodReceiverKind,
        owner: String,
        method: String,
        type_args: Vec<CheckedTy>,
        args: Vec<Reg>,
    },
    CapCall {
        dst: Reg,
        receiver: Option<Reg>,
        cap_type: String,
        method: String,
        host_method: Option<String>,
        is_async: bool,
        args: Vec<Reg>,
    },

    // ── Built-in macros ─────────────────────────────────────────────────
    Format {
        dst: Reg,
        template: CheckedFormatTemplate,
        args: Vec<(Reg, FormatSpec)>,
    },
    Output {
        is_err: bool,
        text: Reg,
    },
    AssertEqFail {
        negate: bool,
        left: Reg,
        right: Reg,
        custom_msg: Option<Reg>,
    },
    Panic {
        kind: PanicKind,
        msg: Option<Reg>,
    },

    // ── Iterators ───────────────────────────────────────────────────────
    IterMake {
        dst: Reg,
        src: Reg,
        kind: IterKind,
        extra: Option<Reg>,
    },
    IterAdapt {
        dst: Reg,
        iter: Reg,
        kind: IterKind,
        arg: Option<Reg>,
    },
    IterNext {
        dst_opt: Reg,
        iter: Reg,
    },
    IterNextJump {
        dst_item: Reg,
        iter: Reg,
        empty_target: u32,
    },
    DropVal {
        src: Reg,
    },
    ClearMoved {
        base: Reg,
        field_idx: u32,
        dyn_idx: Option<Reg>,
    },
    MakeFuture {
        dst: Reg,
        fn_idx: FnIdx,
        captures: Vec<(Reg, CaptureMode)>,
        args: Vec<Reg>,
    },
    MakeCapFuture {
        dst: Reg,
        receiver: Option<Reg>,
        cap_type: String,
        method: String,
        host_method: Option<String>,
        args: Vec<Reg>,
    },
    AwaitFuture {
        dst: Reg,
        future: Reg,
    },
    JoinFutures {
        dst: Reg,
        items: Reg,
        is_any: bool,
    },
}
