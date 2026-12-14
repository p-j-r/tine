use std::fmt;

use tine_check::hir::{
    BuiltinVariantKind, CapTyKind, CaptureMode, CheckedFormatTemplate, CheckedLit, CheckedTy,
    ClosureId, DeriveKind, EnumId, FormatMode, FormatSegment, FormatSpec, IndexKind, IterKind,
    MethodReceiverKind, PanicKind, StructId, TraitId,
};
use tine_syntax::Span;
use tine_syntax::ast::{BinOp, UnaryOp};

use crate::isa::{CapStructKind, Op, Reg, ScalarTy, UnsizeRefKind};
use crate::module::{
    BcConst, BcEnumDesc, BcFunction, BcModule, BcStructDesc, BcTraitDesc, BcTraitMethodSig,
    BcVariantDesc, BcVtable, FORMAT_VERSION,
};

const MAGIC: &[u8; 4] = b"TBC1";
/// Upper bound on single-pass `Vec::with_capacity` to prevent adversarial pre-allocation.
const MAX_PREALLOC: usize = 65_536;

/// Error returned when decoding a serialized [`BcModule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    InvalidMagic,
    UnsupportedVersion(u16),
    InvalidUtf8,
    InvalidChar(u32),
    InvalidTag { kind: &'static str, tag: u8 },
    LengthOverflow,
    MismatchedSpanCount { code_len: usize, spans_len: usize },
    TrailingBytes(usize),
    DepthLimitExceeded(&'static str),
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof => write!(f, "unexpected end of bytecode stream"),
            Self::InvalidMagic => write!(f, "invalid bytecode magic header (expected TBC1)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported bytecode format version {v}"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in bytecode string"),
            Self::InvalidChar(v) => write!(f, "invalid Unicode scalar value {v:#x}"),
            Self::InvalidTag { kind, tag } => write!(f, "invalid tag {tag} for {kind}"),
            Self::LengthOverflow => write!(f, "length exceeds platform usize"),
            Self::MismatchedSpanCount {
                code_len,
                spans_len,
            } => write!(
                f,
                "opcode/span count mismatch: {code_len} opcodes vs {spans_len} spans"
            ),
            Self::TrailingBytes(n) => write!(f, "{n} unexpected trailing byte(s)"),
            Self::DepthLimitExceeded(kind) => write!(f, "{kind} nesting depth limit exceeded"),
        }
    }
}

impl std::error::Error for CodecError {}

impl BcModule {
    /// Encodes this bytecode module into a deterministic, big-endian `TBC1` binary blob.
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        enc.raw(MAGIC);
        enc.u16(self.format_version);
        enc.opt_u32(self.entry_fn);

        enc.vec(&self.strings, |e, s| e.str(s));
        enc.vec(&self.bytes_pool, |e, b| e.bytes(b));
        enc.vec(&self.structs, encode_struct_desc);
        enc.vec(&self.enums, encode_enum_desc);
        enc.vec(&self.traits, encode_trait_desc);
        enc.vec(&self.vtables, encode_vtable);
        enc.vec(&self.consts, encode_const);
        enc.vec(&self.functions, encode_function);

        enc.buf
    }

    /// Decodes a `TBC1` binary blob into a [`BcModule`] with strict bounds checks.
    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        let mut dec = Decoder::new(bytes);
        let magic = dec.read_exact(4)?;
        if magic != MAGIC {
            return Err(CodecError::InvalidMagic);
        }
        let format_version = dec.u16()?;
        if format_version != FORMAT_VERSION {
            return Err(CodecError::UnsupportedVersion(format_version));
        }
        let entry_fn = dec.opt(Decoder::u32)?;

        let strings = dec.vec(Decoder::string)?;
        let bytes_pool = dec.vec(Decoder::bytes_vec)?;
        let structs = dec.vec(decode_struct_desc)?;
        let enums = dec.vec(decode_enum_desc)?;
        let traits = dec.vec(decode_trait_desc)?;
        let vtables = dec.vec(decode_vtable)?;
        let consts = dec.vec(decode_const)?;
        let functions = dec.vec(decode_function)?;

        if dec.remaining() != 0 {
            return Err(CodecError::TrailingBytes(dec.remaining()));
        }

        Ok(Self {
            format_version,
            entry_fn,
            structs,
            enums,
            traits,
            vtables,
            functions,
            consts,
            strings,
            bytes_pool,
        })
    }

    /// Computes the deterministic `"blake3:<64-hex>"` content digest of this bytecode module.
    pub fn blake3_hash(&self) -> String {
        let encoded = self.encode();
        let digest = blake3::hash(&encoded);
        format!("blake3:{}", digest.to_hex())
    }
}

// ── Primitive Encoder / Decoder ──────────────────────────────────────────

struct Encoder {
    buf: Vec<u8>,
}

impl Encoder {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(256),
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn i64(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn i128(&mut self, v: i128) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u128(&mut self, v: u128) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn usize_u64(&mut self, v: usize) {
        self.u64(v as u64);
    }

    fn char(&mut self, c: char) {
        self.u32(c as u32);
    }

    fn f32(&mut self, v: f32) {
        self.u32(v.to_bits());
    }

    fn f64(&mut self, v: f64) {
        self.u64(v.to_bits());
    }

    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    fn bytes(&mut self, bs: &[u8]) {
        let len = u32::try_from(bs.len()).unwrap_or(u32::MAX);
        self.u32(len);
        self.raw(&bs[..len as usize]);
    }

    fn span(&mut self, s: Span) {
        self.u32(s.start);
        self.u32(s.end);
    }

    fn opt<T>(&mut self, val: &Option<T>, f: impl FnOnce(&mut Self, &T)) {
        match val {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                f(self, v);
            }
        }
    }

    fn opt_u32(&mut self, val: Option<u32>) {
        match val {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                self.u32(v);
            }
        }
    }

    fn vec<T>(&mut self, items: &[T], mut f: impl FnMut(&mut Self, &T)) {
        let len = u32::try_from(items.len()).unwrap_or(u32::MAX);
        self.u32(len);
        for item in &items[..len as usize] {
            f(self, item);
        }
    }
}

struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        if self.remaining() < n {
            return Err(CodecError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.read_exact(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, CodecError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(CodecError::InvalidTag { kind: "bool", tag }),
        }
    }

    fn u16(&mut self) -> Result<u16, CodecError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i64(&mut self) -> Result<i64, CodecError> {
        let b = self.read_exact(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i128(&mut self) -> Result<i128, CodecError> {
        let b = self.read_exact(16)?;
        Ok(i128::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ]))
    }

    fn u128(&mut self) -> Result<u128, CodecError> {
        let b = self.read_exact(16)?;
        Ok(u128::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
            b[14], b[15],
        ]))
    }

    fn usize_u64(&mut self) -> Result<usize, CodecError> {
        let v = self.u64()?;
        usize::try_from(v).map_err(|_| CodecError::LengthOverflow)
    }

    fn char(&mut self) -> Result<char, CodecError> {
        let code = self.u32()?;
        char::from_u32(code).ok_or(CodecError::InvalidChar(code))
    }

    fn f32(&mut self) -> Result<f32, CodecError> {
        Ok(f32::from_bits(self.u32()?))
    }

    fn f64(&mut self) -> Result<f64, CodecError> {
        Ok(f64::from_bits(self.u64()?))
    }

    fn bytes_vec(&mut self) -> Result<Vec<u8>, CodecError> {
        let len = self.u32()? as usize;
        if len > self.remaining() {
            return Err(CodecError::UnexpectedEof);
        }
        let slice = self.read_exact(len)?;
        Ok(slice.to_vec())
    }

    fn string(&mut self) -> Result<String, CodecError> {
        let bytes = self.bytes_vec()?;
        String::from_utf8(bytes).map_err(|_| CodecError::InvalidUtf8)
    }

    fn span(&mut self) -> Result<Span, CodecError> {
        let start = self.u32()?;
        let end = self.u32()?;
        Ok(Span::new(start, end))
    }

    fn opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T, CodecError>) -> Result<Option<T>, CodecError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            tag => Err(CodecError::InvalidTag { kind: "Option", tag }),
        }
    }

    fn vec<T>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<T, CodecError>,
    ) -> Result<Vec<T>, CodecError> {
        let len = self.u32()? as usize;
        // Every serialized element consumes >= 1 byte, so count cannot exceed remaining bytes.
        if len > self.remaining() {
            return Err(CodecError::UnexpectedEof);
        }
        let mut out = Vec::with_capacity(len.min(MAX_PREALLOC));
        for _ in 0..len {
            out.push(f(self)?);
        }
        Ok(out)
    }
}

// ── Module Descriptors ───────────────────────────────────────────────────

fn encode_struct_desc(e: &mut Encoder, s: &BcStructDesc) {
    e.str(&s.name);
    e.bool(s.is_tuple);
    e.bool(s.is_unit);
    e.vec(&s.field_names, |e, n| e.str(n));
    e.vec(&s.field_tys, encode_checked_ty);
    e.vec(&s.derives, encode_derive);
    e.bool(s.is_copy);
    e.opt(&s.display_fn, |e, x| e.u32(*x));
    e.opt(&s.debug_fn, |e, x| e.u32(*x));
    e.opt(&s.error_source_fn, |e, x| e.u32(*x));
    e.opt(&s.iter_next_fn, |e, x| e.u32(*x));
    e.opt(&s.iter_next_back_fn, |e, x| e.u32(*x));
    e.opt(&s.iter_len_fn, |e, x| e.u32(*x));
}

fn decode_struct_desc(d: &mut Decoder<'_>) -> Result<BcStructDesc, CodecError> {
    Ok(BcStructDesc {
        name: d.string()?,
        is_tuple: d.bool()?,
        is_unit: d.bool()?,
        field_names: d.vec(Decoder::string)?,
        field_tys: d.vec(decode_checked_ty)?,
        derives: d.vec(decode_derive)?,
        is_copy: d.bool()?,
        display_fn: d.opt(Decoder::u32)?,
        debug_fn: d.opt(Decoder::u32)?,
        error_source_fn: d.opt(Decoder::u32)?,
        iter_next_fn: d.opt(Decoder::u32)?,
        iter_next_back_fn: d.opt(Decoder::u32)?,
        iter_len_fn: d.opt(Decoder::u32)?,
    })
}

fn encode_enum_desc(e: &mut Encoder, en: &BcEnumDesc) {
    e.str(&en.name);
    e.vec(&en.variants, encode_variant_desc);
    e.vec(&en.derives, encode_derive);
    e.bool(en.is_copy);
    e.opt(&en.display_fn, |e, x| e.u32(*x));
    e.opt(&en.debug_fn, |e, x| e.u32(*x));
    e.opt(&en.error_source_fn, |e, x| e.u32(*x));
    e.opt(&en.iter_next_fn, |e, x| e.u32(*x));
    e.opt(&en.iter_next_back_fn, |e, x| e.u32(*x));
    e.opt(&en.iter_len_fn, |e, x| e.u32(*x));
}

fn decode_enum_desc(d: &mut Decoder<'_>) -> Result<BcEnumDesc, CodecError> {
    Ok(BcEnumDesc {
        name: d.string()?,
        variants: d.vec(decode_variant_desc)?,
        derives: d.vec(decode_derive)?,
        is_copy: d.bool()?,
        display_fn: d.opt(Decoder::u32)?,
        debug_fn: d.opt(Decoder::u32)?,
        error_source_fn: d.opt(Decoder::u32)?,
        iter_next_fn: d.opt(Decoder::u32)?,
        iter_next_back_fn: d.opt(Decoder::u32)?,
        iter_len_fn: d.opt(Decoder::u32)?,
    })
}

fn encode_variant_desc(e: &mut Encoder, v: &BcVariantDesc) {
    e.str(&v.name);
    e.bool(v.is_tuple);
    e.bool(v.is_unit);
    e.vec(&v.field_names, |e, n| e.str(n));
    e.vec(&v.field_tys, encode_checked_ty);
    e.opt(&v.discriminant, |e, x| e.i64(*x));
}

fn decode_variant_desc(d: &mut Decoder<'_>) -> Result<BcVariantDesc, CodecError> {
    Ok(BcVariantDesc {
        name: d.string()?,
        is_tuple: d.bool()?,
        is_unit: d.bool()?,
        field_names: d.vec(Decoder::string)?,
        field_tys: d.vec(decode_checked_ty)?,
        discriminant: d.opt(Decoder::i64)?,
    })
}

fn encode_trait_desc(e: &mut Encoder, t: &BcTraitDesc) {
    e.str(&t.name);
    e.vec(&t.methods, |e, m| {
        e.str(&m.name);
        encode_method_recv(e, &m.receiver);
        e.vec(&m.params, encode_checked_ty);
        encode_checked_ty(e, &m.ret_ty);
    });
    e.bool(t.is_object_safe);
}

fn decode_trait_desc(d: &mut Decoder<'_>) -> Result<BcTraitDesc, CodecError> {
    Ok(BcTraitDesc {
        name: d.string()?,
        methods: d.vec(|d| {
            Ok(BcTraitMethodSig {
                name: d.string()?,
                receiver: decode_method_recv(d)?,
                params: d.vec(decode_checked_ty)?,
                ret_ty: decode_checked_ty(d)?,
            })
        })?,
        is_object_safe: d.bool()?,
    })
}

fn encode_vtable(e: &mut Encoder, v: &BcVtable) {
    e.u32(v.trait_id);
    encode_checked_ty(e, &v.concrete_ty);
    e.vec(&v.methods, |e, m| e.u32(*m));
}

fn decode_vtable(d: &mut Decoder<'_>) -> Result<BcVtable, CodecError> {
    Ok(BcVtable {
        trait_id: d.u32()?,
        concrete_ty: decode_checked_ty(d)?,
        methods: d.vec(Decoder::u32)?,
    })
}

fn encode_const(e: &mut Encoder, c: &BcConst) {
    e.str(&c.name);
    encode_checked_ty(e, &c.ty);
    e.u32(c.init_fn);
}

fn decode_const(d: &mut Decoder<'_>) -> Result<BcConst, CodecError> {
    Ok(BcConst {
        name: d.string()?,
        ty: decode_checked_ty(d)?,
        init_fn: d.u32()?,
    })
}

fn encode_function(e: &mut Encoder, f: &BcFunction) {
    e.u32(f.id);
    e.str(&f.name);
    e.bool(f.is_closure);
    e.bool(f.is_async);
    e.u16(f.param_count);
    e.u16(f.capture_count);
    e.u16(f.reg_count);
    e.vec(&f.param_tys, encode_checked_ty);
    encode_checked_ty(e, &f.ret_ty);
    e.vec(&f.callees, |e, c| e.u32(*c));
    e.span(f.source_span);
    e.vec(&f.code, encode_op);
    e.vec(&f.spans, |e, s| e.span(*s));
}

fn decode_function(d: &mut Decoder<'_>) -> Result<BcFunction, CodecError> {
    let id = d.u32()?;
    let name = d.string()?;
    let is_closure = d.bool()?;
    let is_async = d.bool()?;
    let param_count = d.u16()?;
    let capture_count = d.u16()?;
    let reg_count = d.u16()?;
    let param_tys = d.vec(decode_checked_ty)?;
    let ret_ty = decode_checked_ty(d)?;
    let callees = d.vec(Decoder::u32)?;
    let source_span = d.span()?;
    let code = d.vec(decode_op)?;
    let spans = d.vec(Decoder::span)?;
    if code.len() != spans.len() {
        return Err(CodecError::MismatchedSpanCount {
            code_len: code.len(),
            spans_len: spans.len(),
        });
    }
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
        callees,
        source_span,
        code,
        spans,
    })
}

// ── Enums & HIR Types ────────────────────────────────────────────────────

fn encode_derive(e: &mut Encoder, d: &DeriveKind) {
    let tag = match d {
        DeriveKind::Copy => 0,
        DeriveKind::Clone => 1,
        DeriveKind::Debug => 2,
        DeriveKind::PartialEq => 4,
        DeriveKind::Eq => 5,
        DeriveKind::PartialOrd => 6,
        DeriveKind::Ord => 7,
        DeriveKind::Hash => 8,
        DeriveKind::Default => 9,
    };
    e.u8(tag);
}

fn decode_derive(d: &mut Decoder<'_>) -> Result<DeriveKind, CodecError> {
    match d.u8()? {
        0 => Ok(DeriveKind::Copy),
        1 => Ok(DeriveKind::Clone),
        2 => Ok(DeriveKind::Debug),
        4 => Ok(DeriveKind::PartialEq),
        5 => Ok(DeriveKind::Eq),
        6 => Ok(DeriveKind::PartialOrd),
        7 => Ok(DeriveKind::Ord),
        8 => Ok(DeriveKind::Hash),
        9 => Ok(DeriveKind::Default),
        tag => Err(CodecError::InvalidTag {
            kind: "DeriveKind",
            tag,
        }),
    }
}

fn encode_cap_ty_kind(e: &mut Encoder, c: &CapTyKind) {
    let tag = match c {
        CapTyKind::Cx => 0,
        CapTyKind::Dir => 1,
        CapTyKind::FileCap => 2,
        CapTyKind::Agents => 3,
        CapTyKind::Judge => 4,
        CapTyKind::Exec => 5,
        CapTyKind::Transcript => 6,
        CapTyKind::Clock => 7,
        CapTyKind::Rand => 8,
        CapTyKind::Task => 9,
        CapTyKind::AgentHandle => 10,
        CapTyKind::Report => 11,
        CapTyKind::ExecResult => 14,
        CapTyKind::Metadata => 15,
        CapTyKind::DirEntry => 16,
        CapTyKind::Grant => 17,
        CapTyKind::Vc => 18,
        CapTyKind::VcRepo => 19,
        CapTyKind::VcTree => 20,
        CapTyKind::VcDirEntry => 21,
        CapTyKind::VcMetadata => 22,
        CapTyKind::SearchHit => 23,
        CapTyKind::LogEntry => 24,
        CapTyKind::BlameLine => 25,
        CapTyKind::Diagnostic => 26,
        CapTyKind::VcEdit => 27,
        CapTyKind::CommitReq => 28,
        CapTyKind::RevisionRef => 29,
        CapTyKind::CheckRun => 30,
        CapTyKind::SubmitStatus => 31,
        CapTyKind::ChangeStatus => 32,
        CapTyKind::JudgeQuestion => 33,
        CapTyKind::JudgeAnswer => 34,
        CapTyKind::JudgeResponse => 35,
        CapTyKind::CommandCheckMetadata => 36,
        CapTyKind::CommandCheckResult => 37,
        CapTyKind::ExecOpts => 38,
        CapTyKind::TranscriptTurn => 39,
        CapTyKind::TranscriptProposeResult => 40,
        CapTyKind::TranscriptStats => 41,
    };
    e.u8(tag);
}

fn decode_cap_ty_kind(d: &mut Decoder<'_>) -> Result<CapTyKind, CodecError> {
    match d.u8()? {
        0 => Ok(CapTyKind::Cx),
        1 => Ok(CapTyKind::Dir),
        2 => Ok(CapTyKind::FileCap),
        3 => Ok(CapTyKind::Agents),
        4 => Ok(CapTyKind::Judge),
        5 => Ok(CapTyKind::Exec),
        6 => Ok(CapTyKind::Transcript),
        7 => Ok(CapTyKind::Clock),
        8 => Ok(CapTyKind::Rand),
        9 => Ok(CapTyKind::Task),
        10 => Ok(CapTyKind::AgentHandle),
        11 => Ok(CapTyKind::Report),
        14 => Ok(CapTyKind::ExecResult),
        15 => Ok(CapTyKind::Metadata),
        16 => Ok(CapTyKind::DirEntry),
        17 => Ok(CapTyKind::Grant),
        18 => Ok(CapTyKind::Vc),
        19 => Ok(CapTyKind::VcRepo),
        20 => Ok(CapTyKind::VcTree),
        21 => Ok(CapTyKind::VcDirEntry),
        22 => Ok(CapTyKind::VcMetadata),
        23 => Ok(CapTyKind::SearchHit),
        24 => Ok(CapTyKind::LogEntry),
        25 => Ok(CapTyKind::BlameLine),
        26 => Ok(CapTyKind::Diagnostic),
        27 => Ok(CapTyKind::VcEdit),
        28 => Ok(CapTyKind::CommitReq),
        29 => Ok(CapTyKind::RevisionRef),
        30 => Ok(CapTyKind::CheckRun),
        31 => Ok(CapTyKind::SubmitStatus),
        32 => Ok(CapTyKind::ChangeStatus),
        33 => Ok(CapTyKind::JudgeQuestion),
        34 => Ok(CapTyKind::JudgeAnswer),
        35 => Ok(CapTyKind::JudgeResponse),
        36 => Ok(CapTyKind::CommandCheckMetadata),
        37 => Ok(CapTyKind::CommandCheckResult),
        38 => Ok(CapTyKind::ExecOpts),
        39 => Ok(CapTyKind::TranscriptTurn),
        40 => Ok(CapTyKind::TranscriptProposeResult),
        41 => Ok(CapTyKind::TranscriptStats),
        tag => Err(CodecError::InvalidTag {
            kind: "CapTyKind",
            tag,
        }),
    }
}

fn encode_iter_kind(e: &mut Encoder, k: &IterKind) {
    let tag = match k {
        IterKind::SliceIter => 0,
        IterKind::SliceIterMut => 1,
        IterKind::VecIntoIter => 2,
        IterKind::ArrayIntoIter => 3,
        IterKind::StrChars => 4,
        IterKind::StrBytes => 5,
        IterKind::StrLines => 6,
        IterKind::StrSplit => 7,
        IterKind::StrSplitWhitespace => 8,
        IterKind::MapIter => 9,
        IterKind::MapIterMut => 10,
        IterKind::MapIntoIter => 11,
        IterKind::MapKeys => 12,
        IterKind::MapValues => 13,
        IterKind::MapValuesMut => 14,
        IterKind::MapIntoKeys => 15,
        IterKind::MapIntoValues => 16,
        IterKind::SetIter => 17,
        IterKind::SetIntoIter => 18,
        IterKind::OptionIter => 19,
        IterKind::OptionIntoIter => 20,
        IterKind::Range => 21,
        IterKind::RangeInclusive => 22,
        IterKind::Map => 23,
        IterKind::Filter => 24,
        IterKind::FilterMap => 25,
        IterKind::FlatMap => 26,
        IterKind::Flatten => 27,
        IterKind::Enumerate => 28,
        IterKind::Zip => 29,
        IterKind::Chain => 30,
        IterKind::Take => 31,
        IterKind::Skip => 32,
        IterKind::Rev => 33,
        IterKind::Peekable => 34,
        IterKind::Copied => 35,
        IterKind::Cloned => 36,
        IterKind::Inspect => 37,
        IterKind::OpaqueFnIter => 38,
        IterKind::Once => 39,
        IterKind::Repeat => 40,
        IterKind::Empty => 41,
        IterKind::FromFn => 42,
        IterKind::Successors => 43,
        IterKind::UserIter => 44,
    };
    e.u8(tag);
}

fn decode_iter_kind(d: &mut Decoder<'_>) -> Result<IterKind, CodecError> {
    match d.u8()? {
        0 => Ok(IterKind::SliceIter),
        1 => Ok(IterKind::SliceIterMut),
        2 => Ok(IterKind::VecIntoIter),
        3 => Ok(IterKind::ArrayIntoIter),
        4 => Ok(IterKind::StrChars),
        5 => Ok(IterKind::StrBytes),
        6 => Ok(IterKind::StrLines),
        7 => Ok(IterKind::StrSplit),
        8 => Ok(IterKind::StrSplitWhitespace),
        9 => Ok(IterKind::MapIter),
        10 => Ok(IterKind::MapIterMut),
        11 => Ok(IterKind::MapIntoIter),
        12 => Ok(IterKind::MapKeys),
        13 => Ok(IterKind::MapValues),
        14 => Ok(IterKind::MapValuesMut),
        15 => Ok(IterKind::MapIntoKeys),
        16 => Ok(IterKind::MapIntoValues),
        17 => Ok(IterKind::SetIter),
        18 => Ok(IterKind::SetIntoIter),
        19 => Ok(IterKind::OptionIter),
        20 => Ok(IterKind::OptionIntoIter),
        21 => Ok(IterKind::Range),
        22 => Ok(IterKind::RangeInclusive),
        23 => Ok(IterKind::Map),
        24 => Ok(IterKind::Filter),
        25 => Ok(IterKind::FilterMap),
        26 => Ok(IterKind::FlatMap),
        27 => Ok(IterKind::Flatten),
        28 => Ok(IterKind::Enumerate),
        29 => Ok(IterKind::Zip),
        30 => Ok(IterKind::Chain),
        31 => Ok(IterKind::Take),
        32 => Ok(IterKind::Skip),
        33 => Ok(IterKind::Rev),
        34 => Ok(IterKind::Peekable),
        35 => Ok(IterKind::Copied),
        36 => Ok(IterKind::Cloned),
        37 => Ok(IterKind::Inspect),
        38 => Ok(IterKind::OpaqueFnIter),
        39 => Ok(IterKind::Once),
        40 => Ok(IterKind::Repeat),
        41 => Ok(IterKind::Empty),
        42 => Ok(IterKind::FromFn),
        43 => Ok(IterKind::Successors),
        44 => Ok(IterKind::UserIter),
        tag => Err(CodecError::InvalidTag {
            kind: "IterKind",
            tag,
        }),
    }
}

fn encode_checked_ty(e: &mut Encoder, ty: &CheckedTy) {
    match ty {
        CheckedTy::Bool => e.u8(0),
        CheckedTy::Char => e.u8(1),
        CheckedTy::I32 => e.u8(2),
        CheckedTy::I64 => e.u8(3),
        CheckedTy::U8 => e.u8(4),
        CheckedTy::U32 => e.u8(5),
        CheckedTy::U64 => e.u8(6),
        CheckedTy::Usize => e.u8(7),
        CheckedTy::F64 => e.u8(8),
        CheckedTy::Unit => e.u8(9),
        CheckedTy::Never => e.u8(10),
        CheckedTy::Str => e.u8(11),
        CheckedTy::String => e.u8(12),
        CheckedTy::Slice(t) => {
            e.u8(13);
            encode_checked_ty(e, t);
        }
        CheckedTy::Array { elem, len } => {
            e.u8(14);
            encode_checked_ty(e, elem);
            e.usize_u64(*len);
        }
        CheckedTy::Ref { is_mut, inner } => {
            e.u8(15);
            e.bool(*is_mut);
            encode_checked_ty(e, inner);
        }
        CheckedTy::Tuple(elems) => {
            e.u8(16);
            e.vec(elems, encode_checked_ty);
        }
        CheckedTy::Vec(t) => {
            e.u8(17);
            encode_checked_ty(e, t);
        }
        CheckedTy::Option(t) => {
            e.u8(18);
            encode_checked_ty(e, t);
        }
        CheckedTy::Result { ok, err } => {
            e.u8(19);
            encode_checked_ty(e, ok);
            encode_checked_ty(e, err);
        }
        CheckedTy::Box(t) => {
            e.u8(20);
            encode_checked_ty(e, t);
        }
        CheckedTy::BTreeMap { key, val } => {
            e.u8(21);
            encode_checked_ty(e, key);
            encode_checked_ty(e, val);
        }
        CheckedTy::BTreeSet(t) => {
            e.u8(22);
            encode_checked_ty(e, t);
        }
        CheckedTy::HashMap { key, val } => {
            e.u8(23);
            encode_checked_ty(e, key);
            encode_checked_ty(e, val);
        }
        CheckedTy::HashSet(t) => {
            e.u8(24);
            encode_checked_ty(e, t);
        }
        CheckedTy::MapEntry { key, val, is_btree } => {
            e.u8(25);
            encode_checked_ty(e, key);
            encode_checked_ty(e, val);
            e.bool(*is_btree);
        }
        CheckedTy::Range(t) => {
            e.u8(26);
            encode_checked_ty(e, t);
        }
        CheckedTy::RangeInclusive(t) => {
            e.u8(27);
            encode_checked_ty(e, t);
        }
        CheckedTy::Ordering => e.u8(28),
        CheckedTy::Cap(c) => {
            e.u8(29);
            encode_cap_ty_kind(e, c);
        }
        CheckedTy::TineError => e.u8(30),
        CheckedTy::JsonValue => e.u8(31),
        CheckedTy::Regex => e.u8(32),
        CheckedTy::RegexMatch => e.u8(33),
        CheckedTy::Captures => e.u8(34),
        CheckedTy::DiffLine => e.u8(35),
        CheckedTy::DiffTag => e.u8(36),
        CheckedTy::Struct(id) => {
            e.u8(37);
            e.usize_u64(id.0);
        }
        CheckedTy::Enum(id) => {
            e.u8(38);
            e.usize_u64(id.0);
        }
        CheckedTy::DynTrait(id) => {
            e.u8(39);
            e.usize_u64(id.0);
        }
        CheckedTy::FnPtr { params, ret } => {
            e.u8(40);
            e.vec(params, encode_checked_ty);
            encode_checked_ty(e, ret);
        }
        CheckedTy::Closure { id, params, ret } => {
            e.u8(41);
            e.usize_u64(id.0);
            e.vec(params, encode_checked_ty);
            encode_checked_ty(e, ret);
        }
        CheckedTy::Iterator { item, kind } => {
            e.u8(42);
            encode_checked_ty(e, item);
            encode_iter_kind(e, kind);
        }
        CheckedTy::Future(t) => {
            e.u8(43);
            encode_checked_ty(e, t);
        }
        CheckedTy::OpaqueParam { name, is_copy } => {
            e.u8(44);
            e.str(name);
            e.bool(*is_copy);
        }
        CheckedTy::I8 => e.u8(45),
        CheckedTy::I16 => e.u8(46),
        CheckedTy::I128 => e.u8(47),
        CheckedTy::Isize => e.u8(48),
        CheckedTy::U16 => e.u8(49),
        CheckedTy::U128 => e.u8(50),
        CheckedTy::F32 => e.u8(51),
        CheckedTy::FmtFormatter => e.u8(52),
        CheckedTy::FmtError => e.u8(53),
        CheckedTy::FmtAlignment => e.u8(54),
        CheckedTy::FmtDebugStruct => e.u8(55),
        CheckedTy::FmtDebugTuple => e.u8(56),
        CheckedTy::FmtDebugList => e.u8(57),
        CheckedTy::FmtDebugSet => e.u8(58),
        CheckedTy::FmtDebugMap => e.u8(59),
        CheckedTy::DynError => e.u8(60),
        CheckedTy::Rc(t) => {
            e.u8(61);
            encode_checked_ty(e, t);
        }
        CheckedTy::Weak(t) => {
            e.u8(62);
            encode_checked_ty(e, t);
        }
        CheckedTy::RefCell(t) => {
            e.u8(63);
            encode_checked_ty(e, t);
        }
        CheckedTy::Cell(t) => {
            e.u8(64);
            encode_checked_ty(e, t);
        }
        CheckedTy::RefGuard { mut_borrow, inner } => {
            e.u8(65);
            e.bool(*mut_borrow);
            encode_checked_ty(e, inner);
        }
        CheckedTy::BorrowError => e.u8(66),
        CheckedTy::BorrowMutError => e.u8(67),
    }
}

const MAX_TY_DEPTH: usize = 256;

fn decode_checked_ty(d: &mut Decoder<'_>) -> Result<CheckedTy, CodecError> {
    enum TyTask {
        Decode { depth: usize },
        BuildSlice,
        FinishArray,
        BuildRef { is_mut: bool },
        BuildTuple { len: usize },
        BuildVec,
        BuildOption,
        BuildResult,
        BuildBox,
        BuildBTreeMap,
        BuildBTreeSet,
        BuildHashMap,
        BuildHashSet,
        FinishMapEntry,
        BuildRange,
        BuildRangeInclusive,
        BuildFnPtr { param_len: usize },
        BuildClosure { id: ClosureId, param_len: usize },
        FinishIterator,
        BuildFuture,
        BuildRc,
        BuildWeak,
        BuildRefCell,
        BuildCell,
        BuildRefGuard { mut_borrow: bool },
    }

    let mut stack = vec![TyTask::Decode { depth: 0 }];
    let mut values: Vec<CheckedTy> = Vec::new();

    while let Some(task) = stack.pop() {
        match task {
            TyTask::Decode { depth } => {
                if depth > MAX_TY_DEPTH {
                    return Err(CodecError::DepthLimitExceeded("CheckedTy"));
                }
                let next_depth = depth + 1;
                match d.u8()? {
                    0 => values.push(CheckedTy::Bool),
                    1 => values.push(CheckedTy::Char),
                    2 => values.push(CheckedTy::I32),
                    3 => values.push(CheckedTy::I64),
                    4 => values.push(CheckedTy::U8),
                    5 => values.push(CheckedTy::U32),
                    6 => values.push(CheckedTy::U64),
                    7 => values.push(CheckedTy::Usize),
                    8 => values.push(CheckedTy::F64),
                    9 => values.push(CheckedTy::Unit),
                    10 => values.push(CheckedTy::Never),
                    11 => values.push(CheckedTy::Str),
                    12 => values.push(CheckedTy::String),
                    13 => {
                        stack.push(TyTask::BuildSlice);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    14 => {
                        stack.push(TyTask::FinishArray);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    15 => {
                        let is_mut = d.bool()?;
                        stack.push(TyTask::BuildRef { is_mut });
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    16 => {
                        let len = d.u32()? as usize;
                        if len > d.remaining() {
                            return Err(CodecError::UnexpectedEof);
                        }
                        stack.push(TyTask::BuildTuple { len });
                        for _ in 0..len {
                            stack.push(TyTask::Decode { depth: next_depth });
                        }
                    }
                    17 => {
                        stack.push(TyTask::BuildVec);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    18 => {
                        stack.push(TyTask::BuildOption);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    19 => {
                        stack.push(TyTask::BuildResult);
                        stack.push(TyTask::Decode { depth: next_depth });
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    20 => {
                        stack.push(TyTask::BuildBox);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    21 => {
                        stack.push(TyTask::BuildBTreeMap);
                        stack.push(TyTask::Decode { depth: next_depth });
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    22 => {
                        stack.push(TyTask::BuildBTreeSet);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    23 => {
                        stack.push(TyTask::BuildHashMap);
                        stack.push(TyTask::Decode { depth: next_depth });
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    24 => {
                        stack.push(TyTask::BuildHashSet);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    25 => {
                        stack.push(TyTask::FinishMapEntry);
                        stack.push(TyTask::Decode { depth: next_depth });
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    26 => {
                        stack.push(TyTask::BuildRange);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    27 => {
                        stack.push(TyTask::BuildRangeInclusive);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    28 => values.push(CheckedTy::Ordering),
                    29 => values.push(CheckedTy::Cap(decode_cap_ty_kind(d)?)),
                    30 => values.push(CheckedTy::TineError),
                    31 => values.push(CheckedTy::JsonValue),
                    32 => values.push(CheckedTy::Regex),
                    33 => values.push(CheckedTy::RegexMatch),
                    34 => values.push(CheckedTy::Captures),
                    35 => values.push(CheckedTy::DiffLine),
                    36 => values.push(CheckedTy::DiffTag),
                    37 => values.push(CheckedTy::Struct(StructId(d.usize_u64()?))),
                    38 => values.push(CheckedTy::Enum(EnumId(d.usize_u64()?))),
                    39 => values.push(CheckedTy::DynTrait(TraitId(d.usize_u64()?))),
                    40 => {
                        let param_len = d.u32()? as usize;
                        if param_len > d.remaining() {
                            return Err(CodecError::UnexpectedEof);
                        }
                        stack.push(TyTask::BuildFnPtr { param_len });
                        stack.push(TyTask::Decode { depth: next_depth });
                        for _ in 0..param_len {
                            stack.push(TyTask::Decode { depth: next_depth });
                        }
                    }
                    41 => {
                        let id = ClosureId(d.usize_u64()?);
                        let param_len = d.u32()? as usize;
                        if param_len > d.remaining() {
                            return Err(CodecError::UnexpectedEof);
                        }
                        stack.push(TyTask::BuildClosure { id, param_len });
                        stack.push(TyTask::Decode { depth: next_depth });
                        for _ in 0..param_len {
                            stack.push(TyTask::Decode { depth: next_depth });
                        }
                    }
                    42 => {
                        stack.push(TyTask::FinishIterator);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    43 => {
                        stack.push(TyTask::BuildFuture);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    44 => values.push(CheckedTy::OpaqueParam {
                        name: d.string()?,
                        is_copy: d.bool()?,
                    }),
                    45 => values.push(CheckedTy::I8),
                    46 => values.push(CheckedTy::I16),
                    47 => values.push(CheckedTy::I128),
                    48 => values.push(CheckedTy::Isize),
                    49 => values.push(CheckedTy::U16),
                    50 => values.push(CheckedTy::U128),
                    51 => values.push(CheckedTy::F32),
                    52 => values.push(CheckedTy::FmtFormatter),
                    53 => values.push(CheckedTy::FmtError),
                    54 => values.push(CheckedTy::FmtAlignment),
                    55 => values.push(CheckedTy::FmtDebugStruct),
                    56 => values.push(CheckedTy::FmtDebugTuple),
                    57 => values.push(CheckedTy::FmtDebugList),
                    58 => values.push(CheckedTy::FmtDebugSet),
                    59 => values.push(CheckedTy::FmtDebugMap),
                    60 => values.push(CheckedTy::DynError),
                    61 => {
                        stack.push(TyTask::BuildRc);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    62 => {
                        stack.push(TyTask::BuildWeak);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    63 => {
                        stack.push(TyTask::BuildRefCell);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    64 => {
                        stack.push(TyTask::BuildCell);
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    65 => {
                        let mut_borrow = d.bool()?;
                        stack.push(TyTask::BuildRefGuard { mut_borrow });
                        stack.push(TyTask::Decode { depth: next_depth });
                    }
                    66 => values.push(CheckedTy::BorrowError),
                    67 => values.push(CheckedTy::BorrowMutError),
                    tag => {
                        return Err(CodecError::InvalidTag {
                            kind: "CheckedTy",
                            tag,
                        });
                    }
                }
            }
            TyTask::BuildSlice => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Slice(Box::new(inner)));
            }
            TyTask::FinishArray => {
                let elem = values.pop().unwrap();
                let len = d.usize_u64()?;
                values.push(CheckedTy::Array {
                    elem: Box::new(elem),
                    len,
                });
            }
            TyTask::BuildRef { is_mut } => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Ref {
                    is_mut,
                    inner: Box::new(inner),
                });
            }
            TyTask::BuildTuple { len } => {
                let start = values.len() - len;
                let elems = values.drain(start..).collect();
                values.push(CheckedTy::Tuple(elems));
            }
            TyTask::BuildVec => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Vec(Box::new(inner)));
            }
            TyTask::BuildOption => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Option(Box::new(inner)));
            }
            TyTask::BuildResult => {
                let err = values.pop().unwrap();
                let ok = values.pop().unwrap();
                values.push(CheckedTy::Result {
                    ok: Box::new(ok),
                    err: Box::new(err),
                });
            }
            TyTask::BuildBox => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Box(Box::new(inner)));
            }
            TyTask::BuildBTreeMap => {
                let val = values.pop().unwrap();
                let key = values.pop().unwrap();
                values.push(CheckedTy::BTreeMap {
                    key: Box::new(key),
                    val: Box::new(val),
                });
            }
            TyTask::BuildBTreeSet => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::BTreeSet(Box::new(inner)));
            }
            TyTask::BuildHashMap => {
                let val = values.pop().unwrap();
                let key = values.pop().unwrap();
                values.push(CheckedTy::HashMap {
                    key: Box::new(key),
                    val: Box::new(val),
                });
            }
            TyTask::BuildHashSet => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::HashSet(Box::new(inner)));
            }
            TyTask::FinishMapEntry => {
                let val = values.pop().unwrap();
                let key = values.pop().unwrap();
                let is_btree = d.bool()?;
                values.push(CheckedTy::MapEntry {
                    key: Box::new(key),
                    val: Box::new(val),
                    is_btree,
                });
            }
            TyTask::BuildRange => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Range(Box::new(inner)));
            }
            TyTask::BuildRangeInclusive => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::RangeInclusive(Box::new(inner)));
            }
            TyTask::BuildFnPtr { param_len } => {
                let ret = values.pop().unwrap();
                let start = values.len() - param_len;
                let params = values.drain(start..).collect();
                values.push(CheckedTy::FnPtr {
                    params,
                    ret: Box::new(ret),
                });
            }
            TyTask::BuildClosure { id, param_len } => {
                let ret = values.pop().unwrap();
                let start = values.len() - param_len;
                let params = values.drain(start..).collect();
                values.push(CheckedTy::Closure {
                    id,
                    params,
                    ret: Box::new(ret),
                });
            }
            TyTask::FinishIterator => {
                let item = values.pop().unwrap();
                let kind = decode_iter_kind(d)?;
                values.push(CheckedTy::Iterator {
                    item: Box::new(item),
                    kind,
                });
            }
            TyTask::BuildFuture => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Future(Box::new(inner)));
            }
            TyTask::BuildRc => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Rc(Box::new(inner)));
            }
            TyTask::BuildWeak => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Weak(Box::new(inner)));
            }
            TyTask::BuildRefCell => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::RefCell(Box::new(inner)));
            }
            TyTask::BuildCell => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::Cell(Box::new(inner)));
            }
            TyTask::BuildRefGuard { mut_borrow } => {
                let inner = values.pop().unwrap();
                values.push(CheckedTy::RefGuard {
                    mut_borrow,
                    inner: Box::new(inner),
                });
            }
        }
    }

    Ok(values.pop().expect("TyTask loop produces one CheckedTy"))
}

fn encode_scalar_ty(e: &mut Encoder, ty: ScalarTy) {
    let tag = match ty {
        ScalarTy::Bool => 0,
        ScalarTy::Char => 1,
        ScalarTy::I32 => 2,
        ScalarTy::I64 => 3,
        ScalarTy::U8 => 4,
        ScalarTy::U32 => 5,
        ScalarTy::U64 => 6,
        ScalarTy::Usize => 7,
        ScalarTy::F64 => 8,
        ScalarTy::String => 9,
        ScalarTy::Str => 10,
        ScalarTy::I8 => 11,
        ScalarTy::I16 => 12,
        ScalarTy::I128 => 13,
        ScalarTy::Isize => 14,
        ScalarTy::U16 => 15,
        ScalarTy::U128 => 16,
        ScalarTy::F32 => 17,
    };
    e.u8(tag);
}

fn decode_scalar_ty(d: &mut Decoder<'_>) -> Result<ScalarTy, CodecError> {
    match d.u8()? {
        0 => Ok(ScalarTy::Bool),
        1 => Ok(ScalarTy::Char),
        2 => Ok(ScalarTy::I32),
        3 => Ok(ScalarTy::I64),
        4 => Ok(ScalarTy::U8),
        5 => Ok(ScalarTy::U32),
        6 => Ok(ScalarTy::U64),
        7 => Ok(ScalarTy::Usize),
        8 => Ok(ScalarTy::F64),
        9 => Ok(ScalarTy::String),
        10 => Ok(ScalarTy::Str),
        11 => Ok(ScalarTy::I8),
        12 => Ok(ScalarTy::I16),
        13 => Ok(ScalarTy::I128),
        14 => Ok(ScalarTy::Isize),
        15 => Ok(ScalarTy::U16),
        16 => Ok(ScalarTy::U128),
        17 => Ok(ScalarTy::F32),
        tag => Err(CodecError::InvalidTag {
            kind: "ScalarTy",
            tag,
        }),
    }
}

fn encode_method_recv(e: &mut Encoder, rk: &MethodReceiverKind) {
    let tag = match rk {
        MethodReceiverKind::None => 0,
        MethodReceiverKind::Value => 1,
        MethodReceiverKind::Ref => 2,
        MethodReceiverKind::RefMut => 3,
    };
    e.u8(tag);
}

fn decode_method_recv(d: &mut Decoder<'_>) -> Result<MethodReceiverKind, CodecError> {
    match d.u8()? {
        0 => Ok(MethodReceiverKind::None),
        1 => Ok(MethodReceiverKind::Value),
        2 => Ok(MethodReceiverKind::Ref),
        3 => Ok(MethodReceiverKind::RefMut),
        tag => Err(CodecError::InvalidTag {
            kind: "MethodReceiverKind",
            tag,
        }),
    }
}

fn encode_capture_mode(e: &mut Encoder, m: CaptureMode) {
    let tag = match m {
        CaptureMode::ByRef => 0,
        CaptureMode::ByRefMut => 1,
        CaptureMode::ByValue => 2,
    };
    e.u8(tag);
}

fn decode_capture_mode(d: &mut Decoder<'_>) -> Result<CaptureMode, CodecError> {
    match d.u8()? {
        0 => Ok(CaptureMode::ByRef),
        1 => Ok(CaptureMode::ByRefMut),
        2 => Ok(CaptureMode::ByValue),
        tag => Err(CodecError::InvalidTag {
            kind: "CaptureMode",
            tag,
        }),
    }
}

fn encode_index_kind(e: &mut Encoder, k: IndexKind) {
    let tag = match k {
        IndexKind::Vec => 0,
        IndexKind::Slice => 1,
        IndexKind::Array => 2,
        IndexKind::JsonKey => 3,
        IndexKind::JsonIndex => 4,
        IndexKind::MapKey => 5,
        IndexKind::StrRange => 6,
        IndexKind::SliceRange => 7,
    };
    e.u8(tag);
}

fn decode_index_kind(d: &mut Decoder<'_>) -> Result<IndexKind, CodecError> {
    match d.u8()? {
        0 => Ok(IndexKind::Vec),
        1 => Ok(IndexKind::Slice),
        2 => Ok(IndexKind::Array),
        3 => Ok(IndexKind::JsonKey),
        4 => Ok(IndexKind::JsonIndex),
        5 => Ok(IndexKind::MapKey),
        6 => Ok(IndexKind::StrRange),
        7 => Ok(IndexKind::SliceRange),
        tag => Err(CodecError::InvalidTag {
            kind: "IndexKind",
            tag,
        }),
    }
}

fn encode_unsize_ref_kind(e: &mut Encoder, k: UnsizeRefKind) {
    let tag = match k {
        UnsizeRefKind::ArrayToSlice => 0,
        UnsizeRefKind::DerefStr => 1,
        UnsizeRefKind::DerefSlice => 2,
        UnsizeRefKind::RefMutToRef => 3,
    };
    e.u8(tag);
}

fn decode_unsize_ref_kind(d: &mut Decoder<'_>) -> Result<UnsizeRefKind, CodecError> {
    match d.u8()? {
        0 => Ok(UnsizeRefKind::ArrayToSlice),
        1 => Ok(UnsizeRefKind::DerefStr),
        2 => Ok(UnsizeRefKind::DerefSlice),
        3 => Ok(UnsizeRefKind::RefMutToRef),
        tag => Err(CodecError::InvalidTag {
            kind: "UnsizeRefKind",
            tag,
        }),
    }
}

fn encode_cap_struct_kind(e: &mut Encoder, k: CapStructKind) {
    match k {
        CapStructKind::Cap(c) => {
            e.u8(0);
            encode_cap_ty_kind(e, &c);
        }
        CapStructKind::RegexMatch => e.u8(1),
    }
}

fn decode_cap_struct_kind(d: &mut Decoder<'_>) -> Result<CapStructKind, CodecError> {
    match d.u8()? {
        0 => Ok(CapStructKind::Cap(decode_cap_ty_kind(d)?)),
        1 => Ok(CapStructKind::RegexMatch),
        tag => Err(CodecError::InvalidTag {
            kind: "CapStructKind",
            tag,
        }),
    }
}

fn encode_builtin_variant_kind(e: &mut Encoder, k: &BuiltinVariantKind) {
    match k {
        BuiltinVariantKind::OptionSome => e.u8(0),
        BuiltinVariantKind::OptionNone => e.u8(1),
        BuiltinVariantKind::ResultOk => e.u8(2),
        BuiltinVariantKind::ResultErr => e.u8(3),
        BuiltinVariantKind::JsonNull => e.u8(4),
        BuiltinVariantKind::JsonBool => e.u8(5),
        BuiltinVariantKind::JsonInt => e.u8(6),
        BuiltinVariantKind::JsonFloat => e.u8(7),
        BuiltinVariantKind::JsonString => e.u8(8),
        BuiltinVariantKind::JsonArray => e.u8(9),
        BuiltinVariantKind::JsonObject => e.u8(10),
        BuiltinVariantKind::GrantDir => e.u8(11),
        BuiltinVariantKind::GrantFile => e.u8(12),
        BuiltinVariantKind::DiffTagEqual => e.u8(13),
        BuiltinVariantKind::DiffTagDelete => e.u8(14),
        BuiltinVariantKind::DiffTagInsert => e.u8(15),
        BuiltinVariantKind::OrderingLess => e.u8(16),
        BuiltinVariantKind::OrderingEqual => e.u8(17),
        BuiltinVariantKind::OrderingGreater => e.u8(18),
        BuiltinVariantKind::TineError(name) => {
            e.u8(19);
            e.str(name);
        }
        BuiltinVariantKind::GrantVc => e.u8(20),
        BuiltinVariantKind::FmtAlignmentLeft => e.u8(21),
        BuiltinVariantKind::FmtAlignmentRight => e.u8(22),
        BuiltinVariantKind::FmtAlignmentCenter => e.u8(23),
        BuiltinVariantKind::FmtError => e.u8(24),
    }
}

fn decode_builtin_variant_kind(d: &mut Decoder<'_>) -> Result<BuiltinVariantKind, CodecError> {
    match d.u8()? {
        0 => Ok(BuiltinVariantKind::OptionSome),
        1 => Ok(BuiltinVariantKind::OptionNone),
        2 => Ok(BuiltinVariantKind::ResultOk),
        3 => Ok(BuiltinVariantKind::ResultErr),
        4 => Ok(BuiltinVariantKind::JsonNull),
        5 => Ok(BuiltinVariantKind::JsonBool),
        6 => Ok(BuiltinVariantKind::JsonInt),
        7 => Ok(BuiltinVariantKind::JsonFloat),
        8 => Ok(BuiltinVariantKind::JsonString),
        9 => Ok(BuiltinVariantKind::JsonArray),
        10 => Ok(BuiltinVariantKind::JsonObject),
        11 => Ok(BuiltinVariantKind::GrantDir),
        12 => Ok(BuiltinVariantKind::GrantFile),
        13 => Ok(BuiltinVariantKind::DiffTagEqual),
        14 => Ok(BuiltinVariantKind::DiffTagDelete),
        15 => Ok(BuiltinVariantKind::DiffTagInsert),
        16 => Ok(BuiltinVariantKind::OrderingLess),
        17 => Ok(BuiltinVariantKind::OrderingEqual),
        18 => Ok(BuiltinVariantKind::OrderingGreater),
        19 => Ok(BuiltinVariantKind::TineError(d.string()?)),
        20 => Ok(BuiltinVariantKind::GrantVc),
        21 => Ok(BuiltinVariantKind::FmtAlignmentLeft),
        22 => Ok(BuiltinVariantKind::FmtAlignmentRight),
        23 => Ok(BuiltinVariantKind::FmtAlignmentCenter),
        24 => Ok(BuiltinVariantKind::FmtError),
        tag => Err(CodecError::InvalidTag {
            kind: "BuiltinVariantKind",
            tag,
        }),
    }
}

fn encode_unary_op(e: &mut Encoder, op: UnaryOp) {
    let tag = match op {
        UnaryOp::Neg => 0,
        UnaryOp::Not => 1,
        UnaryOp::Deref => 2,
    };
    e.u8(tag);
}

fn decode_unary_op(d: &mut Decoder<'_>) -> Result<UnaryOp, CodecError> {
    match d.u8()? {
        0 => Ok(UnaryOp::Neg),
        1 => Ok(UnaryOp::Not),
        2 => Ok(UnaryOp::Deref),
        tag => Err(CodecError::InvalidTag {
            kind: "UnaryOp",
            tag,
        }),
    }
}

fn encode_bin_op(e: &mut Encoder, op: BinOp) {
    let tag = match op {
        BinOp::Add => 0,
        BinOp::Sub => 1,
        BinOp::Mul => 2,
        BinOp::Div => 3,
        BinOp::Rem => 4,
        BinOp::BitAnd => 5,
        BinOp::BitOr => 6,
        BinOp::BitXor => 7,
        BinOp::Shl => 8,
        BinOp::Shr => 9,
        BinOp::And => 10,
        BinOp::Or => 11,
        BinOp::Eq => 12,
        BinOp::Ne => 13,
        BinOp::Lt => 14,
        BinOp::Le => 15,
        BinOp::Gt => 16,
        BinOp::Ge => 17,
        BinOp::Assign => 18,
        BinOp::AddAssign => 19,
        BinOp::SubAssign => 20,
        BinOp::MulAssign => 21,
        BinOp::DivAssign => 22,
        BinOp::RemAssign => 23,
        BinOp::BitAndAssign => 24,
        BinOp::BitOrAssign => 25,
        BinOp::BitXorAssign => 26,
        BinOp::ShlAssign => 27,
        BinOp::ShrAssign => 28,
    };
    e.u8(tag);
}

fn decode_bin_op(d: &mut Decoder<'_>) -> Result<BinOp, CodecError> {
    match d.u8()? {
        0 => Ok(BinOp::Add),
        1 => Ok(BinOp::Sub),
        2 => Ok(BinOp::Mul),
        3 => Ok(BinOp::Div),
        4 => Ok(BinOp::Rem),
        5 => Ok(BinOp::BitAnd),
        6 => Ok(BinOp::BitOr),
        7 => Ok(BinOp::BitXor),
        8 => Ok(BinOp::Shl),
        9 => Ok(BinOp::Shr),
        10 => Ok(BinOp::And),
        11 => Ok(BinOp::Or),
        12 => Ok(BinOp::Eq),
        13 => Ok(BinOp::Ne),
        14 => Ok(BinOp::Lt),
        15 => Ok(BinOp::Le),
        16 => Ok(BinOp::Gt),
        17 => Ok(BinOp::Ge),
        18 => Ok(BinOp::Assign),
        19 => Ok(BinOp::AddAssign),
        20 => Ok(BinOp::SubAssign),
        21 => Ok(BinOp::MulAssign),
        22 => Ok(BinOp::DivAssign),
        23 => Ok(BinOp::RemAssign),
        24 => Ok(BinOp::BitAndAssign),
        25 => Ok(BinOp::BitOrAssign),
        26 => Ok(BinOp::BitXorAssign),
        27 => Ok(BinOp::ShlAssign),
        28 => Ok(BinOp::ShrAssign),
        tag => Err(CodecError::InvalidTag { kind: "BinOp", tag }),
    }
}

fn encode_panic_kind(e: &mut Encoder, k: PanicKind) {
    let tag = match k {
        PanicKind::Panic => 0,
        PanicKind::Unreachable => 1,
        PanicKind::Todo => 2,
    };
    e.u8(tag);
}

fn decode_panic_kind(d: &mut Decoder<'_>) -> Result<PanicKind, CodecError> {
    match d.u8()? {
        0 => Ok(PanicKind::Panic),
        1 => Ok(PanicKind::Unreachable),
        2 => Ok(PanicKind::Todo),
        tag => Err(CodecError::InvalidTag {
            kind: "PanicKind",
            tag,
        }),
    }
}

fn encode_format_mode(e: &mut Encoder, m: FormatMode) {
    let tag = match m {
        FormatMode::Display => 0,
        FormatMode::Debug => 1,
        FormatMode::DebugPretty => 2,
        FormatMode::LowerHex => 3,
        FormatMode::UpperHex => 4,
        FormatMode::Binary => 5,
        FormatMode::Octal => 6,
        FormatMode::LowerExp => 7,
        FormatMode::UpperExp => 8,
        FormatMode::Pointer => 9,
    };
    e.u8(tag);
}

fn decode_format_mode(d: &mut Decoder<'_>) -> Result<FormatMode, CodecError> {
    match d.u8()? {
        0 => Ok(FormatMode::Display),
        1 => Ok(FormatMode::Debug),
        2 => Ok(FormatMode::DebugPretty),
        3 => Ok(FormatMode::LowerHex),
        4 => Ok(FormatMode::UpperHex),
        5 => Ok(FormatMode::Binary),
        6 => Ok(FormatMode::Octal),
        7 => Ok(FormatMode::LowerExp),
        8 => Ok(FormatMode::UpperExp),
        9 => Ok(FormatMode::Pointer),
        tag => Err(CodecError::InvalidTag {
            kind: "FormatMode",
            tag,
        }),
    }
}

fn encode_format_spec(e: &mut Encoder, s: &FormatSpec) {
    encode_format_mode(e, s.mode);
    e.str(&s.raw_spec);
}

fn decode_format_spec(d: &mut Decoder<'_>) -> Result<FormatSpec, CodecError> {
    Ok(FormatSpec {
        mode: decode_format_mode(d)?,
        raw_spec: d.string()?,
    })
}

fn encode_format_template(e: &mut Encoder, t: &CheckedFormatTemplate) {
    e.str(&t.raw);
    e.vec(&t.segments, |e, seg| match seg {
        FormatSegment::Literal(s) => {
            e.u8(0);
            e.str(s);
        }
        FormatSegment::Placeholder { arg_index, spec } => {
            e.u8(1);
            e.usize_u64(*arg_index);
            encode_format_spec(e, spec);
        }
    });
}

fn decode_format_template(d: &mut Decoder<'_>) -> Result<CheckedFormatTemplate, CodecError> {
    let raw = d.string()?;
    let segments = d.vec(|d| match d.u8()? {
        0 => Ok(FormatSegment::Literal(d.string()?)),
        1 => Ok(FormatSegment::Placeholder {
            arg_index: d.usize_u64()?,
            spec: decode_format_spec(d)?,
        }),
        tag => Err(CodecError::InvalidTag {
            kind: "FormatSegment",
            tag,
        }),
    })?;
    Ok(CheckedFormatTemplate { raw, segments })
}

fn encode_lit(e: &mut Encoder, lit: &CheckedLit) {
    match lit {
        CheckedLit::Bool(b) => {
            e.u8(0);
            e.bool(*b);
        }
        CheckedLit::Char(c) => {
            e.u8(1);
            e.char(*c);
        }
        CheckedLit::Int { val, ty } => {
            e.u8(2);
            e.i128(*val);
            encode_checked_ty(e, ty);
        }
        CheckedLit::Float(v) => {
            e.u8(3);
            e.f64(*v);
        }
        CheckedLit::Str(s) => {
            e.u8(4);
            e.str(s);
        }
        CheckedLit::Byte(b) => {
            e.u8(5);
            e.u8(*b);
        }
        CheckedLit::ByteStr(bs) => {
            e.u8(6);
            e.bytes(bs);
        }
        CheckedLit::UInt(v) => {
            e.u8(7);
            e.u128(*v);
        }
        CheckedLit::Float32(v) => {
            e.u8(8);
            e.f32(*v);
        }
    }
}

fn decode_lit(d: &mut Decoder<'_>) -> Result<CheckedLit, CodecError> {
    match d.u8()? {
        0 => Ok(CheckedLit::Bool(d.bool()?)),
        1 => Ok(CheckedLit::Char(d.char()?)),
        2 => Ok(CheckedLit::Int {
            val: d.i128()?,
            ty: decode_checked_ty(d)?,
        }),
        3 => Ok(CheckedLit::Float(d.f64()?)),
        4 => Ok(CheckedLit::Str(d.string()?)),
        5 => Ok(CheckedLit::Byte(d.u8()?)),
        6 => Ok(CheckedLit::ByteStr(d.bytes_vec()?)),
        7 => Ok(CheckedLit::UInt(d.u128()?)),
        8 => Ok(CheckedLit::Float32(d.f32()?)),
        tag => Err(CodecError::InvalidTag {
            kind: "CheckedLit",
            tag,
        }),
    }
}

// ── Opcodes ──────────────────────────────────────────────────────────────

fn encode_regs(e: &mut Encoder, regs: &[Reg]) {
    e.vec(regs, |e, r| e.u16(*r));
}

fn decode_regs(d: &mut Decoder<'_>) -> Result<Vec<Reg>, CodecError> {
    d.vec(Decoder::u16)
}

fn encode_op(e: &mut Encoder, op: &Op) {
    match op {
        Op::LoadUnit { dst } => {
            e.u8(0);
            e.u16(*dst);
        }
        Op::LoadBool { dst, val } => {
            e.u8(1);
            e.u16(*dst);
            e.bool(*val);
        }
        Op::LoadChar { dst, val } => {
            e.u8(2);
            e.u16(*dst);
            e.char(*val);
        }
        Op::LoadInt { dst, val, ty } => {
            e.u8(3);
            e.u16(*dst);
            e.i128(*val);
            encode_scalar_ty(e, *ty);
        }
        Op::LoadFloat { dst, bits } => {
            e.u8(4);
            e.u16(*dst);
            e.u64(*bits);
        }
        Op::LoadStr { dst, pool_idx } => {
            e.u8(5);
            e.u16(*dst);
            e.u32(*pool_idx);
        }
        Op::LoadBytes { dst, pool_idx } => {
            e.u8(6);
            e.u16(*dst);
            e.u32(*pool_idx);
        }
        Op::LoadFn { dst, fn_idx } => {
            e.u8(7);
            e.u16(*dst);
            e.u32(*fn_idx);
        }
        Op::LoadConst { dst, const_idx } => {
            e.u8(8);
            e.u16(*dst);
            e.u32(*const_idx);
        }
        Op::Move { dst, src } => {
            e.u8(9);
            e.u16(*dst);
            e.u16(*src);
        }
        Op::Copy { dst, src } => {
            e.u8(10);
            e.u16(*dst);
            e.u16(*src);
        }
        Op::CloneVal { dst, src } => {
            e.u8(11);
            e.u16(*dst);
            e.u16(*src);
        }
        Op::MakeTuple { dst, elems } => {
            e.u8(12);
            e.u16(*dst);
            encode_regs(e, elems);
        }
        Op::MakeArray { dst, elems } => {
            e.u8(13);
            e.u16(*dst);
            encode_regs(e, elems);
        }
        Op::MakeArrayRepeat { dst, val, count } => {
            e.u8(14);
            e.u16(*dst);
            e.u16(*val);
            e.usize_u64(*count);
        }
        Op::MakeVec { dst, elems } => {
            e.u8(15);
            e.u16(*dst);
            encode_regs(e, elems);
        }
        Op::MakeVecRepeat { dst, val, count } => {
            e.u8(16);
            e.u16(*dst);
            e.u16(*val);
            e.u16(*count);
        }
        Op::MakeStruct {
            dst,
            struct_id,
            fields,
        } => {
            e.u8(17);
            e.u16(*dst);
            e.u32(*struct_id);
            encode_regs(e, fields);
        }
        Op::MakeCapStruct { dst, kind, fields } => {
            e.u8(18);
            e.u16(*dst);
            encode_cap_struct_kind(e, *kind);
            e.vec(fields, |e, (name, reg)| {
                e.str(name);
                e.u16(*reg);
            });
        }
        Op::MakeEnum {
            dst,
            enum_id,
            variant_idx,
            fields,
        } => {
            e.u8(19);
            e.u16(*dst);
            e.u32(*enum_id);
            e.usize_u64(*variant_idx);
            encode_regs(e, fields);
        }
        Op::MakeBuiltinVariant { dst, kind, fields } => {
            e.u8(20);
            e.u16(*dst);
            encode_builtin_variant_kind(e, kind);
            e.vec(fields, |e, (name, reg)| {
                e.opt(name, |e, n| e.str(n));
                e.u16(*reg);
            });
        }
        Op::MakeRange {
            dst,
            start,
            end,
            inclusive,
        } => {
            e.u8(21);
            e.u16(*dst);
            e.opt(start, |e, r| e.u16(*r));
            e.opt(end, |e, r| e.u16(*r));
            e.bool(*inclusive);
        }
        Op::MakeClosure {
            dst,
            fn_idx,
            captures,
        } => {
            e.u8(22);
            e.u16(*dst);
            e.u32(*fn_idx);
            e.vec(captures, |e, (reg, mode)| {
                e.u16(*reg);
                encode_capture_mode(e, *mode);
            });
        }
        Op::BoxNew { dst, val } => {
            e.u8(23);
            e.u16(*dst);
            e.u16(*val);
        }
        Op::BoxToDyn {
            dst,
            boxed_val,
            vtable_id,
        } => {
            e.u8(24);
            e.u16(*dst);
            e.u16(*boxed_val);
            e.u32(*vtable_id);
        }
        Op::UnsizeRef { dst, src, kind } => {
            e.u8(25);
            e.u16(*dst);
            e.u16(*src);
            encode_unsize_ref_kind(e, *kind);
        }
        Op::RefLocal { dst, src, is_mut } => {
            e.u8(26);
            e.u16(*dst);
            e.u16(*src);
            e.bool(*is_mut);
        }
        Op::RefField {
            dst,
            base,
            field_idx,
            field_name,
            is_mut,
        } => {
            e.u8(27);
            e.u16(*dst);
            e.u16(*base);
            e.opt(field_idx, |e, idx| e.usize_u64(*idx));
            e.str(field_name);
            e.bool(*is_mut);
        }
        Op::RefIndex {
            dst,
            base,
            idx,
            kind,
            is_mut,
        } => {
            e.u8(28);
            e.u16(*dst);
            e.u16(*base);
            e.u16(*idx);
            encode_index_kind(e, *kind);
            e.bool(*is_mut);
        }
        Op::RefVariantField {
            dst,
            src,
            field_idx,
            is_mut,
        } => {
            e.u8(29);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*field_idx);
            e.bool(*is_mut);
        }
        Op::RefBuiltinField {
            dst,
            src,
            field_idx,
            field_name,
            is_mut,
        } => {
            e.u8(30);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*field_idx);
            e.opt(field_name, |e, n| e.str(n));
            e.bool(*is_mut);
        }
        Op::RefDeref {
            dst,
            ptr_reg,
            is_mut,
        } => {
            e.u8(31);
            e.u16(*dst);
            e.u16(*ptr_reg);
            e.bool(*is_mut);
        }
        Op::DerefRead { dst, ptr_reg } => {
            e.u8(32);
            e.u16(*dst);
            e.u16(*ptr_reg);
        }
        Op::DerefWrite { ptr_reg, val } => {
            e.u8(33);
            e.u16(*ptr_reg);
            e.u16(*val);
        }
        Op::ReadField {
            dst,
            base,
            field_idx,
            field_name,
        } => {
            e.u8(34);
            e.u16(*dst);
            e.u16(*base);
            e.opt(field_idx, |e, idx| e.usize_u64(*idx));
            e.str(field_name);
        }
        Op::WriteField {
            base,
            field_idx,
            field_name,
            val,
        } => {
            e.u8(35);
            e.u16(*base);
            e.opt(field_idx, |e, idx| e.usize_u64(*idx));
            e.str(field_name);
            e.u16(*val);
        }
        Op::ReadIndex {
            dst,
            base,
            idx,
            kind,
        } => {
            e.u8(36);
            e.u16(*dst);
            e.u16(*base);
            e.u16(*idx);
            encode_index_kind(e, *kind);
        }
        Op::WriteIndex {
            base,
            idx,
            kind,
            val,
        } => {
            e.u8(37);
            e.u16(*base);
            e.u16(*idx);
            encode_index_kind(e, *kind);
            e.u16(*val);
        }
        Op::Assign { dst, src } => {
            e.u8(38);
            e.u16(*dst);
            e.u16(*src);
        }
        Op::Unary { dst, op, src, ty } => {
            e.u8(39);
            e.u16(*dst);
            encode_unary_op(e, *op);
            e.u16(*src);
            encode_scalar_ty(e, *ty);
        }
        Op::Binary {
            dst,
            op,
            lhs,
            rhs,
            ty,
        } => {
            e.u8(40);
            e.u16(*dst);
            encode_bin_op(e, *op);
            e.u16(*lhs);
            e.u16(*rhs);
            encode_scalar_ty(e, *ty);
        }
        Op::CmpVal { dst, op, lhs, rhs } => {
            e.u8(41);
            e.u16(*dst);
            encode_bin_op(e, *op);
            e.u16(*lhs);
            e.u16(*rhs);
        }
        Op::Cast { dst, src, from, to } => {
            e.u8(42);
            e.u16(*dst);
            e.u16(*src);
            encode_scalar_ty(e, *from);
            encode_scalar_ty(e, *to);
        }
        Op::EnumDiscriminant { dst, src } => {
            e.u8(43);
            e.u16(*dst);
            e.u16(*src);
        }
        Op::Jump(target) => {
            e.u8(44);
            e.u32(*target);
        }
        Op::JumpIfFalse { cond, target } => {
            e.u8(45);
            e.u16(*cond);
            e.u32(*target);
        }
        Op::JumpIfTrue { cond, target } => {
            e.u8(46);
            e.u16(*cond);
            e.u32(*target);
        }
        Op::Return(reg) => {
            e.u8(47);
            e.u16(*reg);
        }
        Op::TestBuiltinVariant {
            dst_bool,
            src,
            kind,
        } => {
            e.u8(48);
            e.u16(*dst_bool);
            e.u16(*src);
            encode_builtin_variant_kind(e, kind);
        }
        Op::GetBuiltinField {
            dst,
            src,
            field_idx,
            field_name,
        } => {
            e.u8(49);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*field_idx);
            e.opt(field_name, |e, n| e.str(n));
        }
        Op::TestEnumVariant {
            dst_bool,
            src,
            enum_id,
            variant_idx,
        } => {
            e.u8(50);
            e.u16(*dst_bool);
            e.u16(*src);
            e.u32(*enum_id);
            e.usize_u64(*variant_idx);
        }
        Op::GetVariantField {
            dst,
            src,
            field_idx,
        } => {
            e.u8(51);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*field_idx);
        }
        Op::GetTupleField { dst, src, idx } => {
            e.u8(52);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*idx);
        }
        Op::GetStructField {
            dst,
            src,
            field_idx,
        } => {
            e.u8(53);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*field_idx);
        }
        Op::GetCapField {
            dst,
            src,
            field_name,
        } => {
            e.u8(54);
            e.u16(*dst);
            e.u16(*src);
            e.str(field_name);
        }
        Op::SliceLen { dst_usize, src } => {
            e.u8(55);
            e.u16(*dst_usize);
            e.u16(*src);
        }
        Op::SliceGet { dst, src, idx } => {
            e.u8(56);
            e.u16(*dst);
            e.u16(*src);
            e.usize_u64(*idx);
        }
        Op::EqConst { dst_bool, src, lit } => {
            e.u8(57);
            e.u16(*dst_bool);
            e.u16(*src);
            encode_lit(e, lit);
        }
        Op::RangeContains {
            dst_bool,
            start,
            end,
            inclusive,
            val,
        } => {
            e.u8(58);
            e.u16(*dst_bool);
            e.opt(start, |e, r| e.u16(*r));
            e.opt(end, |e, r| e.u16(*r));
            e.bool(*inclusive);
            e.u16(*val);
        }
        Op::Call { dst, fn_idx, args } => {
            e.u8(59);
            e.u16(*dst);
            e.u32(*fn_idx);
            encode_regs(e, args);
        }
        Op::CallClosure { dst, closure, args } => {
            e.u8(60);
            e.u16(*dst);
            e.u16(*closure);
            encode_regs(e, args);
        }
        Op::CallDyn {
            dst,
            dyn_obj,
            method_idx,
            args,
        } => {
            e.u8(61);
            e.u16(*dst);
            e.u16(*dyn_obj);
            e.usize_u64(*method_idx);
            encode_regs(e, args);
        }
        Op::CallBuiltin {
            dst,
            path,
            type_args,
            args,
        } => {
            e.u8(62);
            e.u16(*dst);
            e.str(path);
            e.vec(type_args, encode_checked_ty);
            encode_regs(e, args);
        }
        Op::CallMethod {
            dst,
            receiver,
            receiver_kind,
            owner,
            method,
            type_args,
            args,
        } => {
            e.u8(63);
            e.u16(*dst);
            e.u16(*receiver);
            encode_method_recv(e, receiver_kind);
            e.str(owner);
            e.str(method);
            e.vec(type_args, encode_checked_ty);
            encode_regs(e, args);
        }
        Op::CapCall {
            dst,
            receiver,
            cap_type,
            method,
            host_method,
            is_async,
            args,
        } => {
            e.u8(64);
            e.u16(*dst);
            e.opt(receiver, |e, r| e.u16(*r));
            e.str(cap_type);
            e.str(method);
            e.opt(host_method, |e, s| e.str(s));
            e.bool(*is_async);
            encode_regs(e, args);
        }
        Op::Format {
            dst,
            template,
            args,
        } => {
            e.u8(65);
            e.u16(*dst);
            encode_format_template(e, template);
            e.vec(args, |e, (reg, spec)| {
                e.u16(*reg);
                encode_format_spec(e, spec);
            });
        }
        Op::Output { is_err, text } => {
            e.u8(66);
            e.bool(*is_err);
            e.u16(*text);
        }
        Op::AssertEqFail {
            negate,
            left,
            right,
            custom_msg,
        } => {
            e.u8(67);
            e.bool(*negate);
            e.u16(*left);
            e.u16(*right);
            e.opt(custom_msg, |e, r| e.u16(*r));
        }
        Op::Panic { kind, msg } => {
            e.u8(68);
            encode_panic_kind(e, *kind);
            e.opt(msg, |e, r| e.u16(*r));
        }
        Op::IterMake {
            dst,
            src,
            kind,
            extra,
        } => {
            e.u8(69);
            e.u16(*dst);
            e.u16(*src);
            encode_iter_kind(e, kind);
            e.opt(extra, |e, r| e.u16(*r));
        }
        Op::IterAdapt {
            dst,
            iter,
            kind,
            arg,
        } => {
            e.u8(70);
            e.u16(*dst);
            e.u16(*iter);
            encode_iter_kind(e, kind);
            e.opt(arg, |e, r| e.u16(*r));
        }
        Op::IterNext { dst_opt, iter } => {
            e.u8(71);
            e.u16(*dst_opt);
            e.u16(*iter);
        }
        Op::IterNextJump {
            dst_item,
            iter,
            empty_target,
        } => {
            e.u8(80);
            e.u16(*dst_item);
            e.u16(*iter);
            e.u32(*empty_target);
        }
        Op::LoadU128 { dst, val } => {
            e.u8(72);
            e.u16(*dst);
            e.u128(*val);
        }
        Op::LoadF32 { dst, bits } => {
            e.u8(73);
            e.u16(*dst);
            e.u32(*bits);
        }
        Op::DropVal { src } => {
            e.u8(74);
            e.u16(*src);
        }
        Op::ClearMoved {
            base,
            field_idx,
            dyn_idx,
        } => {
            e.u8(75);
            e.u16(*base);
            e.u32(*field_idx);
            e.opt(dyn_idx, |e, r| e.u16(*r));
        }
        Op::MakeFuture {
            dst,
            fn_idx,
            captures,
            args,
        } => {
            e.u8(76);
            e.u16(*dst);
            e.u32(*fn_idx);
            e.vec(captures, |e, (r, m)| {
                e.u16(*r);
                encode_capture_mode(e, *m);
            });
            encode_regs(e, args);
        }
        Op::MakeCapFuture {
            dst,
            receiver,
            cap_type,
            method,
            host_method,
            args,
        } => {
            e.u8(77);
            e.u16(*dst);
            e.opt(receiver, |e, r| e.u16(*r));
            e.str(cap_type);
            e.str(method);
            e.opt(host_method, |e, s| e.str(s));
            encode_regs(e, args);
        }
        Op::AwaitFuture { dst, future } => {
            e.u8(78);
            e.u16(*dst);
            e.u16(*future);
        }
        Op::JoinFutures { dst, items, is_any } => {
            e.u8(79);
            e.u16(*dst);
            e.u16(*items);
            e.bool(*is_any);
        }
    }
}

fn decode_op(d: &mut Decoder<'_>) -> Result<Op, CodecError> {
    match d.u8()? {
        0 => Ok(Op::LoadUnit { dst: d.u16()? }),
        1 => Ok(Op::LoadBool {
            dst: d.u16()?,
            val: d.bool()?,
        }),
        2 => Ok(Op::LoadChar {
            dst: d.u16()?,
            val: d.char()?,
        }),
        3 => Ok(Op::LoadInt {
            dst: d.u16()?,
            val: d.i128()?,
            ty: decode_scalar_ty(d)?,
        }),
        4 => Ok(Op::LoadFloat {
            dst: d.u16()?,
            bits: d.u64()?,
        }),
        5 => Ok(Op::LoadStr {
            dst: d.u16()?,
            pool_idx: d.u32()?,
        }),
        6 => Ok(Op::LoadBytes {
            dst: d.u16()?,
            pool_idx: d.u32()?,
        }),
        7 => Ok(Op::LoadFn {
            dst: d.u16()?,
            fn_idx: d.u32()?,
        }),
        8 => Ok(Op::LoadConst {
            dst: d.u16()?,
            const_idx: d.u32()?,
        }),
        9 => Ok(Op::Move {
            dst: d.u16()?,
            src: d.u16()?,
        }),
        10 => Ok(Op::Copy {
            dst: d.u16()?,
            src: d.u16()?,
        }),
        11 => Ok(Op::CloneVal {
            dst: d.u16()?,
            src: d.u16()?,
        }),
        12 => Ok(Op::MakeTuple {
            dst: d.u16()?,
            elems: decode_regs(d)?,
        }),
        13 => Ok(Op::MakeArray {
            dst: d.u16()?,
            elems: decode_regs(d)?,
        }),
        14 => Ok(Op::MakeArrayRepeat {
            dst: d.u16()?,
            val: d.u16()?,
            count: d.usize_u64()?,
        }),
        15 => Ok(Op::MakeVec {
            dst: d.u16()?,
            elems: decode_regs(d)?,
        }),
        16 => Ok(Op::MakeVecRepeat {
            dst: d.u16()?,
            val: d.u16()?,
            count: d.u16()?,
        }),
        17 => Ok(Op::MakeStruct {
            dst: d.u16()?,
            struct_id: d.u32()?,
            fields: decode_regs(d)?,
        }),
        18 => Ok(Op::MakeCapStruct {
            dst: d.u16()?,
            kind: decode_cap_struct_kind(d)?,
            fields: d.vec(|d| Ok((d.string()?, d.u16()?)))?,
        }),
        19 => Ok(Op::MakeEnum {
            dst: d.u16()?,
            enum_id: d.u32()?,
            variant_idx: d.usize_u64()?,
            fields: decode_regs(d)?,
        }),
        20 => Ok(Op::MakeBuiltinVariant {
            dst: d.u16()?,
            kind: decode_builtin_variant_kind(d)?,
            fields: d.vec(|d| Ok((d.opt(Decoder::string)?, d.u16()?)))?,
        }),
        21 => Ok(Op::MakeRange {
            dst: d.u16()?,
            start: d.opt(Decoder::u16)?,
            end: d.opt(Decoder::u16)?,
            inclusive: d.bool()?,
        }),
        22 => Ok(Op::MakeClosure {
            dst: d.u16()?,
            fn_idx: d.u32()?,
            captures: d.vec(|d| Ok((d.u16()?, decode_capture_mode(d)?)))?,
        }),
        23 => Ok(Op::BoxNew {
            dst: d.u16()?,
            val: d.u16()?,
        }),
        24 => Ok(Op::BoxToDyn {
            dst: d.u16()?,
            boxed_val: d.u16()?,
            vtable_id: d.u32()?,
        }),
        25 => Ok(Op::UnsizeRef {
            dst: d.u16()?,
            src: d.u16()?,
            kind: decode_unsize_ref_kind(d)?,
        }),
        26 => Ok(Op::RefLocal {
            dst: d.u16()?,
            src: d.u16()?,
            is_mut: d.bool()?,
        }),
        27 => Ok(Op::RefField {
            dst: d.u16()?,
            base: d.u16()?,
            field_idx: d.opt(Decoder::usize_u64)?,
            field_name: d.string()?,
            is_mut: d.bool()?,
        }),
        28 => Ok(Op::RefIndex {
            dst: d.u16()?,
            base: d.u16()?,
            idx: d.u16()?,
            kind: decode_index_kind(d)?,
            is_mut: d.bool()?,
        }),
        29 => Ok(Op::RefVariantField {
            dst: d.u16()?,
            src: d.u16()?,
            field_idx: d.usize_u64()?,
            is_mut: d.bool()?,
        }),
        30 => Ok(Op::RefBuiltinField {
            dst: d.u16()?,
            src: d.u16()?,
            field_idx: d.usize_u64()?,
            field_name: d.opt(Decoder::string)?,
            is_mut: d.bool()?,
        }),
        31 => Ok(Op::RefDeref {
            dst: d.u16()?,
            ptr_reg: d.u16()?,
            is_mut: d.bool()?,
        }),
        32 => Ok(Op::DerefRead {
            dst: d.u16()?,
            ptr_reg: d.u16()?,
        }),
        33 => Ok(Op::DerefWrite {
            ptr_reg: d.u16()?,
            val: d.u16()?,
        }),
        34 => Ok(Op::ReadField {
            dst: d.u16()?,
            base: d.u16()?,
            field_idx: d.opt(Decoder::usize_u64)?,
            field_name: d.string()?,
        }),
        35 => Ok(Op::WriteField {
            base: d.u16()?,
            field_idx: d.opt(Decoder::usize_u64)?,
            field_name: d.string()?,
            val: d.u16()?,
        }),
        36 => Ok(Op::ReadIndex {
            dst: d.u16()?,
            base: d.u16()?,
            idx: d.u16()?,
            kind: decode_index_kind(d)?,
        }),
        37 => Ok(Op::WriteIndex {
            base: d.u16()?,
            idx: d.u16()?,
            kind: decode_index_kind(d)?,
            val: d.u16()?,
        }),
        38 => Ok(Op::Assign {
            dst: d.u16()?,
            src: d.u16()?,
        }),
        39 => Ok(Op::Unary {
            dst: d.u16()?,
            op: decode_unary_op(d)?,
            src: d.u16()?,
            ty: decode_scalar_ty(d)?,
        }),
        40 => Ok(Op::Binary {
            dst: d.u16()?,
            op: decode_bin_op(d)?,
            lhs: d.u16()?,
            rhs: d.u16()?,
            ty: decode_scalar_ty(d)?,
        }),
        41 => Ok(Op::CmpVal {
            dst: d.u16()?,
            op: decode_bin_op(d)?,
            lhs: d.u16()?,
            rhs: d.u16()?,
        }),
        42 => Ok(Op::Cast {
            dst: d.u16()?,
            src: d.u16()?,
            from: decode_scalar_ty(d)?,
            to: decode_scalar_ty(d)?,
        }),
        43 => Ok(Op::EnumDiscriminant {
            dst: d.u16()?,
            src: d.u16()?,
        }),
        44 => Ok(Op::Jump(d.u32()?)),
        45 => Ok(Op::JumpIfFalse {
            cond: d.u16()?,
            target: d.u32()?,
        }),
        46 => Ok(Op::JumpIfTrue {
            cond: d.u16()?,
            target: d.u32()?,
        }),
        47 => Ok(Op::Return(d.u16()?)),
        48 => Ok(Op::TestBuiltinVariant {
            dst_bool: d.u16()?,
            src: d.u16()?,
            kind: decode_builtin_variant_kind(d)?,
        }),
        49 => Ok(Op::GetBuiltinField {
            dst: d.u16()?,
            src: d.u16()?,
            field_idx: d.usize_u64()?,
            field_name: d.opt(Decoder::string)?,
        }),
        50 => Ok(Op::TestEnumVariant {
            dst_bool: d.u16()?,
            src: d.u16()?,
            enum_id: d.u32()?,
            variant_idx: d.usize_u64()?,
        }),
        51 => Ok(Op::GetVariantField {
            dst: d.u16()?,
            src: d.u16()?,
            field_idx: d.usize_u64()?,
        }),
        52 => Ok(Op::GetTupleField {
            dst: d.u16()?,
            src: d.u16()?,
            idx: d.usize_u64()?,
        }),
        53 => Ok(Op::GetStructField {
            dst: d.u16()?,
            src: d.u16()?,
            field_idx: d.usize_u64()?,
        }),
        54 => Ok(Op::GetCapField {
            dst: d.u16()?,
            src: d.u16()?,
            field_name: d.string()?,
        }),
        55 => Ok(Op::SliceLen {
            dst_usize: d.u16()?,
            src: d.u16()?,
        }),
        56 => Ok(Op::SliceGet {
            dst: d.u16()?,
            src: d.u16()?,
            idx: d.usize_u64()?,
        }),
        57 => Ok(Op::EqConst {
            dst_bool: d.u16()?,
            src: d.u16()?,
            lit: decode_lit(d)?,
        }),
        58 => Ok(Op::RangeContains {
            dst_bool: d.u16()?,
            start: d.opt(Decoder::u16)?,
            end: d.opt(Decoder::u16)?,
            inclusive: d.bool()?,
            val: d.u16()?,
        }),
        59 => Ok(Op::Call {
            dst: d.u16()?,
            fn_idx: d.u32()?,
            args: decode_regs(d)?,
        }),
        60 => Ok(Op::CallClosure {
            dst: d.u16()?,
            closure: d.u16()?,
            args: decode_regs(d)?,
        }),
        61 => Ok(Op::CallDyn {
            dst: d.u16()?,
            dyn_obj: d.u16()?,
            method_idx: d.usize_u64()?,
            args: decode_regs(d)?,
        }),
        62 => Ok(Op::CallBuiltin {
            dst: d.u16()?,
            path: d.string()?,
            type_args: d.vec(decode_checked_ty)?,
            args: decode_regs(d)?,
        }),
        63 => Ok(Op::CallMethod {
            dst: d.u16()?,
            receiver: d.u16()?,
            receiver_kind: decode_method_recv(d)?,
            owner: d.string()?,
            method: d.string()?,
            type_args: d.vec(decode_checked_ty)?,
            args: decode_regs(d)?,
        }),
        64 => Ok(Op::CapCall {
            dst: d.u16()?,
            receiver: d.opt(Decoder::u16)?,
            cap_type: d.string()?,
            method: d.string()?,
            host_method: d.opt(Decoder::string)?,
            is_async: d.bool()?,
            args: decode_regs(d)?,
        }),
        65 => Ok(Op::Format {
            dst: d.u16()?,
            template: decode_format_template(d)?,
            args: d.vec(|d| Ok((d.u16()?, decode_format_spec(d)?)))?,
        }),
        66 => Ok(Op::Output {
            is_err: d.bool()?,
            text: d.u16()?,
        }),
        67 => Ok(Op::AssertEqFail {
            negate: d.bool()?,
            left: d.u16()?,
            right: d.u16()?,
            custom_msg: d.opt(Decoder::u16)?,
        }),
        68 => Ok(Op::Panic {
            kind: decode_panic_kind(d)?,
            msg: d.opt(Decoder::u16)?,
        }),
        69 => Ok(Op::IterMake {
            dst: d.u16()?,
            src: d.u16()?,
            kind: decode_iter_kind(d)?,
            extra: d.opt(Decoder::u16)?,
        }),
        70 => Ok(Op::IterAdapt {
            dst: d.u16()?,
            iter: d.u16()?,
            kind: decode_iter_kind(d)?,
            arg: d.opt(Decoder::u16)?,
        }),
        71 => Ok(Op::IterNext {
            dst_opt: d.u16()?,
            iter: d.u16()?,
        }),
        72 => Ok(Op::LoadU128 {
            dst: d.u16()?,
            val: d.u128()?,
        }),
        73 => Ok(Op::LoadF32 {
            dst: d.u16()?,
            bits: d.u32()?,
        }),
        74 => Ok(Op::DropVal { src: d.u16()? }),
        75 => Ok(Op::ClearMoved {
            base: d.u16()?,
            field_idx: d.u32()?,
            dyn_idx: d.opt(Decoder::u16)?,
        }),
        76 => Ok(Op::MakeFuture {
            dst: d.u16()?,
            fn_idx: d.u32()?,
            captures: d.vec(|d| Ok((d.u16()?, decode_capture_mode(d)?)))?,
            args: decode_regs(d)?,
        }),
        77 => Ok(Op::MakeCapFuture {
            dst: d.u16()?,
            receiver: d.opt(Decoder::u16)?,
            cap_type: d.string()?,
            method: d.string()?,
            host_method: d.opt(Decoder::string)?,
            args: decode_regs(d)?,
        }),
        78 => Ok(Op::AwaitFuture {
            dst: d.u16()?,
            future: d.u16()?,
        }),
        79 => Ok(Op::JoinFutures {
            dst: d.u16()?,
            items: d.u16()?,
            is_any: d.bool()?,
        }),
        80 => Ok(Op::IterNextJump {
            dst_item: d.u16()?,
            iter: d.u16()?,
            empty_target: d.u32()?,
        }),
        tag => Err(CodecError::InvalidTag { kind: "Op", tag }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_all_opcodes_and_bit_exact_floats() {
        let ops = vec![
            Op::LoadUnit { dst: 0 },
            Op::LoadBool { dst: 1, val: true },
            Op::LoadChar { dst: 2, val: '🦀' },
            Op::LoadInt {
                dst: 3,
                val: i128::MIN,
                ty: ScalarTy::I64,
            },
            Op::LoadInt {
                dst: 4,
                val: i128::MAX,
                ty: ScalarTy::U64,
            },
            Op::LoadFloat {
                dst: 5,
                bits: (-0.0f64).to_bits(),
            },
            Op::LoadFloat {
                dst: 6,
                bits: f64::NAN.to_bits(),
            },
            Op::LoadStr {
                dst: 7,
                pool_idx: 0,
            },
            Op::LoadBytes {
                dst: 8,
                pool_idx: 0,
            },
            Op::LoadFn { dst: 9, fn_idx: 0 },
            Op::LoadConst {
                dst: 10,
                const_idx: 0,
            },
            Op::Move { dst: 1, src: 2 },
            Op::Copy { dst: 2, src: 3 },
            Op::CloneVal { dst: 3, src: 4 },
            Op::MakeTuple {
                dst: 0,
                elems: vec![1, 2],
            },
            Op::MakeArray {
                dst: 0,
                elems: vec![1, 2],
            },
            Op::MakeArrayRepeat {
                dst: 0,
                val: 1,
                count: 5,
            },
            Op::MakeVec {
                dst: 0,
                elems: vec![1],
            },
            Op::MakeVecRepeat {
                dst: 0,
                val: 1,
                count: 2,
            },
            Op::MakeStruct {
                dst: 0,
                struct_id: 0,
                fields: vec![1],
            },
            Op::MakeCapStruct {
                dst: 0,
                kind: CapStructKind::RegexMatch,
                fields: vec![("start".to_owned(), 1)],
            },
            Op::MakeEnum {
                dst: 0,
                enum_id: 0,
                variant_idx: 0,
                fields: vec![1],
            },
            Op::MakeBuiltinVariant {
                dst: 0,
                kind: BuiltinVariantKind::TineError("Custom".to_owned()),
                fields: vec![(None, 1)],
            },
            Op::MakeRange {
                dst: 0,
                start: Some(1),
                end: None,
                inclusive: true,
            },
            Op::MakeClosure {
                dst: 0,
                fn_idx: 0,
                captures: vec![(1, CaptureMode::ByRefMut)],
            },
            Op::BoxNew { dst: 0, val: 1 },
            Op::BoxToDyn {
                dst: 0,
                boxed_val: 1,
                vtable_id: 0,
            },
            Op::UnsizeRef {
                dst: 0,
                src: 1,
                kind: UnsizeRefKind::DerefStr,
            },
            Op::RefLocal {
                dst: 0,
                src: 1,
                is_mut: true,
            },
            Op::RefField {
                dst: 0,
                base: 1,
                field_idx: Some(0),
                field_name: "x".to_owned(),
                is_mut: false,
            },
            Op::RefIndex {
                dst: 0,
                base: 1,
                idx: 2,
                kind: IndexKind::MapKey,
                is_mut: true,
            },
            Op::RefVariantField {
                dst: 0,
                src: 1,
                field_idx: 0,
                is_mut: false,
            },
            Op::RefBuiltinField {
                dst: 0,
                src: 1,
                field_idx: 0,
                field_name: Some("writable".to_owned()),
                is_mut: false,
            },
            Op::RefDeref {
                dst: 0,
                ptr_reg: 1,
                is_mut: true,
            },
            Op::DerefRead { dst: 0, ptr_reg: 1 },
            Op::DerefWrite { ptr_reg: 0, val: 1 },
            Op::ReadField {
                dst: 0,
                base: 1,
                field_idx: None,
                field_name: "len".to_owned(),
            },
            Op::WriteField {
                base: 0,
                field_idx: Some(1),
                field_name: "y".to_owned(),
                val: 2,
            },
            Op::ReadIndex {
                dst: 0,
                base: 1,
                idx: 2,
                kind: IndexKind::JsonKey,
            },
            Op::WriteIndex {
                base: 0,
                idx: 1,
                kind: IndexKind::Vec,
                val: 2,
            },
            Op::Assign { dst: 0, src: 1 },
            Op::Unary {
                dst: 0,
                op: UnaryOp::Neg,
                src: 1,
                ty: ScalarTy::I32,
            },
            Op::Binary {
                dst: 0,
                op: BinOp::Shr,
                lhs: 1,
                rhs: 2,
                ty: ScalarTy::U64,
            },
            Op::CmpVal {
                dst: 0,
                op: BinOp::Le,
                lhs: 1,
                rhs: 2,
            },
            Op::Cast {
                dst: 0,
                src: 1,
                from: ScalarTy::U8,
                to: ScalarTy::Char,
            },
            Op::EnumDiscriminant { dst: 0, src: 1 },
            Op::Jump(3),
            Op::JumpIfFalse { cond: 0, target: 4 },
            Op::JumpIfTrue { cond: 0, target: 5 },
            Op::Return(0),
            Op::TestBuiltinVariant {
                dst_bool: 0,
                src: 1,
                kind: BuiltinVariantKind::JsonObject,
            },
            Op::GetBuiltinField {
                dst: 0,
                src: 1,
                field_idx: 0,
                field_name: None,
            },
            Op::TestEnumVariant {
                dst_bool: 0,
                src: 1,
                enum_id: 0,
                variant_idx: 1,
            },
            Op::GetVariantField {
                dst: 0,
                src: 1,
                field_idx: 0,
            },
            Op::GetTupleField {
                dst: 0,
                src: 1,
                idx: 0,
            },
            Op::GetStructField {
                dst: 0,
                src: 1,
                field_idx: 0,
            },
            Op::GetCapField {
                dst: 0,
                src: 1,
                field_name: "repo".to_owned(),
            },
            Op::SliceLen {
                dst_usize: 0,
                src: 1,
            },
            Op::SliceGet {
                dst: 0,
                src: 1,
                idx: 2,
            },
            Op::EqConst {
                dst_bool: 0,
                src: 1,
                lit: CheckedLit::ByteStr(b"abc".to_vec()),
            },
            Op::RangeContains {
                dst_bool: 0,
                start: Some(1),
                end: Some(2),
                inclusive: false,
                val: 3,
            },
            Op::Call {
                dst: 0,
                fn_idx: 0,
                args: vec![1],
            },
            Op::CallClosure {
                dst: 0,
                closure: 1,
                args: vec![2],
            },
            Op::CallDyn {
                dst: 0,
                dyn_obj: 1,
                method_idx: 0,
                args: vec![2],
            },
            Op::CallBuiltin {
                dst: 0,
                path: "tine_std::json::to_string".to_owned(),
                type_args: vec![CheckedTy::String],
                args: vec![1],
            },
            Op::CallMethod {
                dst: 0,
                receiver: 1,
                receiver_kind: MethodReceiverKind::RefMut,
                owner: "Vec".to_owned(),
                method: "push".to_owned(),
                type_args: vec![CheckedTy::I32],
                args: vec![2],
            },
            Op::CapCall {
                dst: 0,
                receiver: None,
                cap_type: "Agents".to_owned(),
                method: "join_all".to_owned(),
                host_method: Some("join_all".to_owned()),
                is_async: true,
                args: vec![1],
            },
            Op::Format {
                dst: 0,
                template: CheckedFormatTemplate {
                    raw: "{:?}".to_owned(),
                    segments: vec![FormatSegment::Placeholder {
                        arg_index: 0,
                        spec: FormatSpec {
                            mode: FormatMode::DebugPretty,
                            raw_spec: "#?".to_owned(),
                        },
                    }],
                },
                args: vec![(
                    1,
                    FormatSpec {
                        mode: FormatMode::DebugPretty,
                        raw_spec: "#?".to_owned(),
                    },
                )],
            },
            Op::Output {
                is_err: true,
                text: 0,
            },
            Op::AssertEqFail {
                negate: false,
                left: 0,
                right: 1,
                custom_msg: Some(2),
            },
            Op::Panic {
                kind: PanicKind::Todo,
                msg: None,
            },
            Op::IterMake {
                dst: 0,
                src: 1,
                kind: IterKind::StrSplit,
                extra: Some(2),
            },
            Op::IterAdapt {
                dst: 0,
                iter: 1,
                kind: IterKind::Map,
                arg: Some(2),
            },
            Op::IterNext {
                dst_opt: 0,
                iter: 1,
            },
            Op::IterNextJump {
                dst_item: 0,
                iter: 1,
                empty_target: 42,
            },
            Op::DropVal { src: 0 },
            Op::ClearMoved {
                base: 0,
                field_idx: 2,
                dyn_idx: Some(1),
            },
            Op::MakeFuture {
                dst: 2,
                fn_idx: 0,
                captures: vec![(0, CaptureMode::ByValue)],
                args: vec![1],
            },
            Op::MakeCapFuture {
                dst: 2,
                receiver: Some(0),
                cap_type: "Dir".to_owned(),
                method: "read_to_string".to_owned(),
                host_method: Some("read_to_string".to_owned()),
                args: vec![1],
            },
            Op::AwaitFuture { dst: 0, future: 2 },
            Op::JoinFutures {
                dst: 0,
                items: 1,
                is_any: true,
            },
        ];

        let spans = vec![Span::new(1, 5); ops.len()];
        let module = BcModule {
            format_version: FORMAT_VERSION,
            entry_fn: Some(0),
            structs: vec![BcStructDesc {
                name: "S".to_owned(),
                is_tuple: false,
                is_unit: false,
                field_names: vec!["x".to_owned()],
                field_tys: vec![CheckedTy::I32],
                derives: vec![DeriveKind::Copy, DeriveKind::Clone],
                is_copy: true,
                display_fn: None,
                debug_fn: None,
                error_source_fn: None,
                iter_next_fn: None,
                iter_next_back_fn: None,
                iter_len_fn: None,
            }],
            enums: vec![BcEnumDesc {
                name: "E".to_owned(),
                variants: vec![BcVariantDesc {
                    name: "V".to_owned(),
                    is_tuple: true,
                    is_unit: false,
                    field_names: vec!["0".to_owned()],
                    field_tys: vec![CheckedTy::Usize],
                    discriminant: Some(7),
                }],
                derives: vec![DeriveKind::Debug],
                is_copy: false,
                display_fn: None,
                debug_fn: None,
                error_source_fn: None,
                iter_next_fn: None,
                iter_next_back_fn: None,
                iter_len_fn: None,
            }],
            traits: vec![BcTraitDesc {
                name: "T".to_owned(),
                methods: vec![BcTraitMethodSig {
                    name: "m".to_owned(),
                    receiver: MethodReceiverKind::Ref,
                    params: vec![CheckedTy::Str],
                    ret_ty: CheckedTy::Unit,
                }],
                is_object_safe: true,
            }],
            vtables: vec![BcVtable {
                trait_id: 0,
                concrete_ty: CheckedTy::Struct(StructId(0)),
                methods: vec![0],
            }],
            functions: vec![BcFunction {
                id: 0,
                name: "run".to_owned(),
                is_closure: false,
                is_async: true,
                param_count: 1,
                capture_count: 0,
                reg_count: 12,
                param_tys: vec![CheckedTy::Cap(CapTyKind::Cx)],
                ret_ty: CheckedTy::Result {
                    ok: Box::new(CheckedTy::Unit),
                    err: Box::new(CheckedTy::TineError),
                },
                callees: vec![0],
                source_span: Span::new(0, 100),
                code: ops,
                spans,
            }],
            consts: vec![BcConst {
                name: "C".to_owned(),
                ty: CheckedTy::Bool,
                init_fn: 0,
            }],
            strings: vec!["hello".to_owned()],
            bytes_pool: vec![vec![0, 255]],
        };

        let bytes = module.encode();
        let decoded = BcModule::decode(&bytes).expect("decode should succeed");
        // Verify bit-exact NaN and -0.0 preservation
        match (&decoded.functions[0].code[5], &decoded.functions[0].code[6]) {
            (Op::LoadFloat { bits: neg_zero, .. }, Op::LoadFloat { bits: nan_bits, .. }) => {
                assert_eq!(*neg_zero, (-0.0f64).to_bits());
                assert_eq!(*nan_bits, f64::NAN.to_bits());
            }
            other => panic!("unexpected float ops: {other:?}"),
        }
        assert_eq!(decoded.blake3_hash(), module.blake3_hash());
    }
}
