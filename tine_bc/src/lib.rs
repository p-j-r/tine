#![forbid(unsafe_code)]

//! `tine_bc` — Register-based bytecode ISA, compiler from `tine_check::CheckedProgram`,
//! deterministic binary codec (`TBC1`), and `blake3:` hashing.

pub mod codec;
pub mod compile;
pub mod isa;
pub mod module;

pub use codec::CodecError;
pub use compile::{CompileError, compile_program};
pub use isa::{CapStructKind, FnIdx, Op, Reg, ScalarTy, UnsizeRefKind};
pub use module::{
    BcConst, BcEnumDesc, BcFunction, BcModule, BcStructDesc, BcTraitDesc, BcTraitMethodSig,
    BcVariantDesc, BcVtable, FORMAT_VERSION,
};
