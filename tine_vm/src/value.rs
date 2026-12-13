use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};

use serde::{Deserialize, Serialize};
use tine_bc::{FnIdx, Reg};
use tine_check::hir::CapTyKind;
use tine_std::diff::DiffTag;

/// Index into [`crate::heap::MeteredHeap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HeapId(pub u32);

/// Opaque capability handle index into [`crate::caps::CapTable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CapId(pub u32);

impl CapId {
    /// Sentinel capability ID representing a capability disabled in the VM's [`tine_proto::CapProfile`].
    pub const DISABLED: Self = Self(u32::MAX);
}

/// Ordering value mirroring `std::cmp::Ordering`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OrderingVal {
    Less,
    Equal,
    Greater,
}

impl OrderingVal {
    pub fn discriminant(self) -> i64 {
        match self {
            Self::Less => -1,
            Self::Equal => 0,
            Self::Greater => 1,
        }
    }
}

impl From<Ordering> for OrderingVal {
    fn from(o: Ordering) -> Self {
        match o {
            Ordering::Less => Self::Less,
            Ordering::Equal => Self::Equal,
            Ordering::Greater => Self::Greater,
        }
    }
}

impl From<OrderingVal> for Ordering {
    fn from(o: OrderingVal) -> Self {
        match o {
            OrderingVal::Less => Ordering::Less,
            OrderingVal::Equal => Ordering::Equal,
            OrderingVal::Greater => Ordering::Greater,
        }
    }
}

/// Diff tag value mirroring `tine_std::diff::DiffTag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiffTagVal {
    Equal,
    Delete,
    Insert,
}

impl DiffTagVal {
    pub fn discriminant(self) -> i64 {
        match self {
            Self::Equal => 0,
            Self::Delete => 1,
            Self::Insert => 2,
        }
    }
}

impl From<DiffTag> for DiffTagVal {
    fn from(t: DiffTag) -> Self {
        match t {
            DiffTag::Equal => Self::Equal,
            DiffTag::Delete => Self::Delete,
            DiffTag::Insert => Self::Insert,
        }
    }
}

impl From<DiffTagVal> for DiffTag {
    fn from(t: DiffTagVal) -> Self {
        match t {
            DiffTagVal::Equal => DiffTag::Equal,
            DiffTagVal::Delete => DiffTag::Delete,
            DiffTagVal::Insert => DiffTag::Insert,
        }
    }
}

/// Root location for a [`Place`] reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PlaceRoot {
    Local { frame_idx: usize, reg: Reg },
    Heap(HeapId),
    StaticStr(u32),
    StaticBytes(u32),
    StaticJsonNull,
}

/// Projection step from a [`PlaceRoot`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Projection {
    Field(usize),
    ClosureCapture(usize),
    CapField(String),
    Index(usize),
    MapKey(ValueKey),
    MapEntryKey(ValueKey),
    JsonKey(String),
    SliceRange { start: usize, end: usize },
    AsBytes,
    Deref,
    IterPendingItem,
    IterPeekedItem,
    UserIterState,
    SuccessorsCurItem,
}

/// Concrete memory/register location backing `&T`, `&mut T`, `&[T]`, `&str`, and Q2 field getters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Place {
    pub root: PlaceRoot,
    pub proj: Vec<Projection>,
    pub is_mut: bool,
}

impl Place {
    pub fn local(frame_idx: usize, reg: Reg, is_mut: bool) -> Self {
        Self {
            root: PlaceRoot::Local { frame_idx, reg },
            proj: Vec::new(),
            is_mut,
        }
    }

    pub fn heap(id: HeapId, is_mut: bool) -> Self {
        Self {
            root: PlaceRoot::Heap(id),
            proj: Vec::new(),
            is_mut,
        }
    }

    pub fn heap_proj(id: HeapId, proj: Vec<Projection>, is_mut: bool) -> Self {
        Self {
            root: PlaceRoot::Heap(id),
            proj,
            is_mut,
        }
    }

    pub fn static_str(pool_idx: u32) -> Self {
        Self {
            root: PlaceRoot::StaticStr(pool_idx),
            proj: Vec::new(),
            is_mut: false,
        }
    }

    pub fn static_bytes(pool_idx: u32) -> Self {
        Self {
            root: PlaceRoot::StaticBytes(pool_idx),
            proj: Vec::new(),
            is_mut: false,
        }
    }

    pub fn with_mut(&self, is_mut: bool) -> Self {
        Self {
            root: self.root.clone(),
            proj: self.proj.clone(),
            is_mut,
        }
    }
}

/// Runtime register value in `tine_vm`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Value {
    Unit,
    Bool(bool),
    Char(char),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    I128(i128),
    Isize(i64),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Usize(u64),
    #[serde(with = "f32_bits")]
    F32(f32),
    #[serde(with = "f64_bits")]
    F64(f64),
    Ordering(OrderingVal),
    DiffTag(DiffTagVal),
    FmtAlignment(u8),
    FmtError,
    FnPtr(FnIdx),
    Cap(CapId),
    Heap(HeapId),
    Ref(Place),
    Rc(HeapId),
    Weak(Option<HeapId>),
    RefGuard(HeapId),
}

mod f32_bits {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &f32, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(val.to_bits())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f32, D::Error> {
        let bits = u32::deserialize(d)?;
        Ok(f32::from_bits(bits))
    }
}

mod f64_bits {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(val: &f64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(val.to_bits())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<f64, D::Error> {
        let bits = u64::deserialize(d)?;
        Ok(f64::from_bits(bits))
    }
}

impl Value {
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_char(&self) -> Option<char> {
        match self {
            Self::Char(c) => Some(*c),
            _ => None,
        }
    }

    pub fn as_usize(&self) -> Option<usize> {
        match self {
            Self::Usize(u) => usize::try_from(*u).ok(),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(u) | Self::Usize(u) => Some(*u),
            Self::U8(u) => Some(*u as u64),
            Self::U16(u) => Some(*u as u64),
            Self::U32(u) => Some(*u as u64),
            Self::U128(u) => u64::try_from(*u).ok(),
            Self::I8(i) if *i >= 0 => Some(*i as u64),
            Self::I16(i) if *i >= 0 => Some(*i as u64),
            Self::I32(i) if *i >= 0 => Some(*i as u64),
            Self::I64(i) | Self::Isize(i) if *i >= 0 => Some(*i as u64),
            Self::I128(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }

    pub fn as_i128(&self) -> Option<i128> {
        match self {
            Self::I8(v) => Some(*v as i128),
            Self::I16(v) => Some(*v as i128),
            Self::I32(v) => Some(*v as i128),
            Self::I64(v) | Self::Isize(v) => Some(*v as i128),
            Self::I128(v) => Some(*v),
            Self::U8(v) => Some(*v as i128),
            Self::U16(v) => Some(*v as i128),
            Self::U32(v) => Some(*v as i128),
            Self::U64(v) | Self::Usize(v) => Some(*v as i128),
            Self::U128(v) => i128::try_from(*v).ok(),
            _ => None,
        }
    }

    pub fn is_scalar_copy(&self) -> bool {
        matches!(
            self,
            Self::Unit
                | Self::Bool(_)
                | Self::Char(_)
                | Self::I8(_)
                | Self::I16(_)
                | Self::I32(_)
                | Self::I64(_)
                | Self::I128(_)
                | Self::Isize(_)
                | Self::U8(_)
                | Self::U16(_)
                | Self::U32(_)
                | Self::U64(_)
                | Self::U128(_)
                | Self::Usize(_)
                | Self::F32(_)
                | Self::F64(_)
                | Self::Ordering(_)
                | Self::DiffTag(_)
                | Self::FnPtr(_)
        )
    }
}

/// Hashable, totally-ordered key representation for `BTreeMap`, `BTreeSet`, `HashMap`, and `HashSet`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ValueKey {
    Unit,
    Bool(bool),
    Char(char),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    I128(i128),
    Isize(i64),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    Usize(u64),
    String(String),
    Ordering(OrderingVal),
    DiffTag(DiffTagVal),
    FmtAlignment(u8),
    FmtError,
    Tuple(Vec<ValueKey>),
    Array(Vec<ValueKey>),
    Vec(Vec<ValueKey>),
    Option(Option<Box<ValueKey>>),
    Result(std::result::Result<Box<ValueKey>, Box<ValueKey>>),
    Struct {
        struct_id: u32,
        fields: Vec<ValueKey>,
    },
    Enum {
        enum_id: u32,
        variant_idx: usize,
        fields: Vec<ValueKey>,
    },
    RegexMatch {
        start: u64,
        end: u64,
        text: String,
    },
    DiffLine {
        tag: DiffTagVal,
        value: String,
    },
    CapStruct {
        kind: CapTyKind,
        fields: BTreeMap<String, ValueKey>,
    },
}

impl Hash for ValueKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Self::Unit => 0_u8.hash(state),
            Self::Bool(v) => v.hash(state),
            Self::Char(v) => v.hash(state),
            Self::I8(v) => v.hash(state),
            Self::I16(v) => v.hash(state),
            Self::I32(v) => v.hash(state),
            Self::I64(v) => v.hash(state),
            Self::I128(v) => v.hash(state),
            Self::Isize(v) => (*v as isize).hash(state),
            Self::U8(v) => v.hash(state),
            Self::U16(v) => v.hash(state),
            Self::U32(v) => v.hash(state),
            Self::U64(v) => v.hash(state),
            Self::U128(v) => v.hash(state),
            Self::Usize(v) => (*v as usize).hash(state),
            Self::String(v) => v.hash(state),
            Self::Ordering(v) => Ordering::from(*v).hash(state),
            Self::DiffTag(v) => v.discriminant().hash(state),
            Self::FmtAlignment(v) => v.hash(state),
            Self::FmtError => 1_u8.hash(state),
            Self::Tuple(elems) | Self::Array(elems) => {
                for e in elems {
                    e.hash(state);
                }
            }
            Self::Vec(elems) => elems.hash(state),
            Self::Option(opt) => opt.hash(state),
            Self::Result(res) => res.hash(state),
            Self::Struct { fields, .. } => {
                for f in fields {
                    f.hash(state);
                }
            }
            Self::Enum {
                variant_idx,
                fields,
                ..
            } => {
                variant_idx.hash(state);
                for f in fields {
                    f.hash(state);
                }
            }
            Self::RegexMatch { start, end, text } => {
                (*start as usize).hash(state);
                (*end as usize).hash(state);
                text.hash(state);
            }
            Self::DiffLine { tag, value } => {
                tag.discriminant().hash(state);
                value.hash(state);
            }
            Self::CapStruct { fields, .. } => {
                for v in fields.values() {
                    v.hash(state);
                }
            }
        }
    }
}
