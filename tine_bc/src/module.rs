use serde::{Deserialize, Serialize};
use tine_check::hir::{CheckedTy, DeriveKind, MethodReceiverKind};
use tine_syntax::Span;

use crate::isa::{FnIdx, Op};

/// Current binary bytecode format version.
pub const FORMAT_VERSION: u16 = 1;

/// Compiled Tine bytecode module ready for execution by `tine_vm` or deterministic serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BcModule {
    pub format_version: u16,
    pub entry_fn: Option<FnIdx>,
    pub structs: Vec<BcStructDesc>,
    pub enums: Vec<BcEnumDesc>,
    pub traits: Vec<BcTraitDesc>,
    pub vtables: Vec<BcVtable>,
    pub functions: Vec<BcFunction>,
    pub consts: Vec<BcConst>,
    pub strings: Vec<String>,
    pub bytes_pool: Vec<Vec<u8>>,
}

/// Runtime descriptor for a monomorphized user `struct`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcStructDesc {
    pub name: String,
    pub is_tuple: bool,
    pub is_unit: bool,
    pub field_names: Vec<String>,
    pub field_tys: Vec<CheckedTy>,
    pub derives: Vec<DeriveKind>,
    pub is_copy: bool,
    pub display_fn: Option<FnIdx>,
    pub debug_fn: Option<FnIdx>,
    pub error_source_fn: Option<FnIdx>,
    pub iter_next_fn: Option<FnIdx>,
    pub iter_next_back_fn: Option<FnIdx>,
    pub iter_len_fn: Option<FnIdx>,
}

/// Runtime descriptor for a monomorphized user `enum`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcEnumDesc {
    pub name: String,
    pub variants: Vec<BcVariantDesc>,
    pub derives: Vec<DeriveKind>,
    pub is_copy: bool,
    pub display_fn: Option<FnIdx>,
    pub debug_fn: Option<FnIdx>,
    pub error_source_fn: Option<FnIdx>,
    pub iter_next_fn: Option<FnIdx>,
    pub iter_next_back_fn: Option<FnIdx>,
    pub iter_len_fn: Option<FnIdx>,
}

/// Descriptor for one variant of a [`BcEnumDesc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcVariantDesc {
    pub name: String,
    pub is_tuple: bool,
    pub is_unit: bool,
    pub field_names: Vec<String>,
    pub field_tys: Vec<CheckedTy>,
    pub discriminant: Option<i64>,
}

/// Descriptor for a user `trait`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcTraitDesc {
    pub name: String,
    pub methods: Vec<BcTraitMethodSig>,
    pub is_object_safe: bool,
}

/// Signature of a single method in a [`BcTraitDesc`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcTraitMethodSig {
    pub name: String,
    pub receiver: MethodReceiverKind,
    pub params: Vec<CheckedTy>,
    pub ret_ty: CheckedTy,
}

/// Virtual method dispatch table for `Box<dyn Trait>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcVtable {
    pub trait_id: u32,
    pub concrete_ty: CheckedTy,
    pub methods: Vec<FnIdx>,
}

/// Compiled bytecode function, lifted closure body, or const initializer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BcFunction {
    pub id: FnIdx,
    pub name: String,
    pub is_closure: bool,
    pub is_async: bool,
    pub is_pure_fastpath_eligible: bool,
    pub param_count: u16,
    pub capture_count: u16,
    pub reg_count: u16,
    pub param_tys: Vec<CheckedTy>,
    pub ret_ty: CheckedTy,
    pub callees: Vec<FnIdx>,
    pub source_span: Span,
    pub code: Vec<Op>,
    pub spans: Vec<Span>,
}

/// Compiled module-level `const` item with its initializer function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BcConst {
    pub name: String,
    pub ty: CheckedTy,
    pub init_fn: FnIdx,
}
