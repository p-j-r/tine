//! Explicit, versioned big-endian binary snapshot codec (`TINE` V1/V2).
//!
//! ## Wire Layout
//!
//! All integers (`u16`, `u32`, `u64`, `i64`, `i128`) are big-endian.
//! `usize` values are encoded as `u64` BE. `f64` values are encoded as IEEE-754
//! `u64` bit patterns (`f64::to_bits`). `char` values are encoded as `u32` BE
//! Unicode scalar values. `bool` is `0u8 | 1u8`. `Option<T>` is `0u8` (`None`) or
//! `1u8` followed by `T`. Sequences and strings are `u32` BE length-prefixed.
//!
//! 1. Magic: `b"TINE"` (4 bytes)
//! 2. Version: `u16` BE (`1` = V1, `2` = V2)
//! 3. `bytecode_hash`: length-prefixed UTF-8 string (`"blake3:<64-hex>"`)
//! 4. `hasher_id`: length-prefixed UTF-8 string (`"siphash13-v1"`)
//! 5. **V2 only**: `path_table`: `u32` count + `u8` tag per function (`0 = Vm | 1 = Compiled`)
//! 6. `VmLimits`: `max_fuel`, `max_memory_bytes`, `max_recursion_depth`, `max_output_bytes`,
//!    `default_max_host_calls`, `max_host_calls_per_cap`
//! 7. Counters: `allow_exec`, `fuel_used`, `host_calls_used`, `output_bytes_used`, `finished`
//! 8. `CapTable`: `root_cx`, `entries`, `calls_by_capability`
//! 9. `MeteredHeap`: `used_bytes`, `peak_bytes`, `max_memory_bytes`, `free_list`, `slots`
//! 10. `frames`: `Vec<CallFrame>`
//! 11. `const_vals`: `Vec<Option<Value>>`
//! 12. `pending_host_call`: `Option<PendingHostCall>`
//! 13. `stdout`, `stderr`: UTF-8 strings
//! 14. `fn_fuel_stats`: `Vec<FnFuelStats>`
//! 15. Integrity trailer: 32-byte raw BLAKE3 checksum of all preceding bytes

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tine_bc::{BcModule, ScalarTy};
use tine_check::hir::{CapTyKind, FormatMode, FormatSegment, FormatSpec};
use tine_std::collections::HashMap as DetHashMap;
use tine_std::json::Value as JsonValue;
use tine_vm::VmSnapshotData;
use tine_vm::caps::{CapEntry, CapTable, PendingHostCall, PendingHostCallKind};
use tine_vm::error::{FnFuelStats, HostCallRequest, VmLimits};
use tine_vm::snapshot::{FnExecMode, PathTable};
use tine_vm::format_and_traits::{
    FmtContainerKind, FmtFrame, FmtValuePhase, FormatEvalState, FormatFinishTarget, MutSliceTarget,
};
use tine_vm::heap::{
    ClosureCapture, CompiledRegex, DebugBuilderKind, DebugBuilderState, FmtState, FutureState,
    GrantVal, HeapObj, HeapSlot, JsonRepr, MeteredHeap,
};
use tine_vm::iter::{
    IterEvalState, IterFinishTarget, IterFrame, IterFramePhase, IterNode, MapIntoKind, MapIterKind,
    SliceRootKind, StrPat, StrSliceRef,
};
use tine_vm::value::{
    CapId, DiffTagVal, HeapId, OrderingVal, Place, PlaceRoot, Projection, Value, ValueKey,
};
use tine_vm::vm::{
    CallFrame, JoinEvalState, ReturnTarget, SortByPhase, SortByState, SortKeyState, Vm,
};

use crate::error::SnapError;

/// Snapshot container magic prefix (`b"TINE"`).
pub const MAGIC: &[u8; 4] = b"TINE";
/// Legacy snapshot format version (no `PathTable`).
pub const VERSION_V1: u16 = 1;
/// Intermediate snapshot format version (includes `PathTable`).
pub const VERSION_V2: u16 = 2;
/// Current snapshot format version (B1/B2/B4/B5 numeric, format/iterator, RC/Cell, async extensions).
pub const VERSION_V3: u16 = 3;
/// Latest supported snapshot format version.
pub const LATEST_VERSION: u16 = VERSION_V3;

const TRAILER_LEN: usize = 32;
const MAX_PREALLOC: usize = 4_096;
const MAX_VEC_ELEMS: usize = 16_777_216;
const MAX_BYTE_LEN: usize = 128 * 1024 * 1024;
const MAX_DEPTH: usize = 512;

/// Summary of a pending host call inside [`SnapshotMeta`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingHostCallMeta {
    pub capability: String,
    pub method: String,
}

/// Lightweight metadata extracted by [`inspect`] without restoring a [`Vm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub magic: [u8; 4],
    pub version: u16,
    pub bytecode_hash: String,
    pub hasher_id: String,
    pub fuel_used: u64,
    pub heap_bytes: u64,
    pub frame_count: usize,
    pub finished: bool,
    pub pending_host_call: Option<PendingHostCallMeta>,
}

/// Encodes a [`VmSnapshotData`] as a V3 (latest) binary snapshot with trailing BLAKE3 checksum.
pub fn encode_v3(data: &VmSnapshotData) -> Result<Vec<u8>, SnapError> {
    encode_with_version(data, VERSION_V3)
}

/// Encodes a [`VmSnapshotData`] as a V2 binary snapshot with trailing BLAKE3 checksum.
pub fn encode_v2(data: &VmSnapshotData) -> Result<Vec<u8>, SnapError> {
    encode_with_version(data, VERSION_V2)
}

/// Encodes a [`VmSnapshotData`] as a V1 binary snapshot (without `PathTable`) for migration testing.
pub fn encode_v1(data: &VmSnapshotData) -> Result<Vec<u8>, SnapError> {
    encode_with_version(data, VERSION_V1)
}

/// Decodes a V3 (latest) binary snapshot after verifying its magic, version, and BLAKE3 trailer.
pub fn decode_latest(bytes: &[u8]) -> Result<VmSnapshotData, SnapError> {
    let (version, payload) = verify_and_split_payload(bytes)?;
    if version != LATEST_VERSION {
        return Err(SnapError::UnsupportedVersion(version));
    }
    decode_payload(version, payload, 0)
}

/// Decodes a V1, V2, or V3 binary snapshot, migrating V1 to latest using `PathTable::all_vm(fn_count)`.
pub fn decode_and_migrate(bytes: &[u8], fn_count: usize) -> Result<VmSnapshotData, SnapError> {
    if fn_count > MAX_VEC_ELEMS {
        return Err(SnapError::LimitExceeded(format!(
            "fn_count {fn_count} exceeds maximum {MAX_VEC_ELEMS}"
        )));
    }
    let (version, payload) = verify_and_split_payload(bytes)?;
    decode_payload(version, payload, fn_count)
}

/// Verifies magic, version, and BLAKE3 trailer, then extracts [`SnapshotMeta`] without a `BcModule`.
pub fn inspect(bytes: &[u8]) -> Result<SnapshotMeta, SnapError> {
    let (version, payload) = verify_and_split_payload(bytes)?;
    let data = decode_payload(version, payload, 0)?;
    Ok(SnapshotMeta {
        magic: *MAGIC,
        version,
        bytecode_hash: data.bytecode_hash,
        hasher_id: data.hasher_id,
        fuel_used: data.fuel_used,
        heap_bytes: data.heap.used_bytes,
        frame_count: data.frames.len(),
        finished: data.finished,
        pending_host_call: data.pending_host_call.map(|p| PendingHostCallMeta {
            capability: p.request.capability,
            method: p.request.method,
        }),
    })
}

/// Captures the state of a [`Vm`] and encodes it as a V3 binary snapshot.
pub fn snapshot_vm(vm: &Vm) -> Result<Vec<u8>, SnapError> {
    let data = VmSnapshotData::from_vm(vm);
    encode_v3(&data)
}

/// Restores a [`Vm`] from a V1, V2, or V3 binary snapshot, validating bytecode hash, hasher ID, and limits.
pub fn restore_vm(
    bytes: &[u8],
    module: impl Into<Arc<BcModule>>,
) -> Result<Vm, SnapError> {
    let module = module.into();
    let data = decode_and_migrate(bytes, module.functions.len())?;
    data.into_vm(module).map_err(SnapError::Vm)
}

pub(crate) fn verify_and_split_payload(bytes: &[u8]) -> Result<(u16, &[u8]), SnapError> {
    if bytes.len() < 4 {
        return Err(SnapError::UnexpectedEof);
    }
    if &bytes[..4] != MAGIC {
        return Err(SnapError::InvalidMagic);
    }
    if bytes.len() < 6 {
        return Err(SnapError::UnexpectedEof);
    }
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    if version != VERSION_V1 && version != VERSION_V2 && version != VERSION_V3 {
        return Err(SnapError::UnsupportedVersion(version));
    }
    if bytes.len() < 6 + TRAILER_LEN {
        return Err(SnapError::UnexpectedEof);
    }
    let payload_end = bytes.len() - TRAILER_LEN;
    let expected = blake3::hash(&bytes[..payload_end]);
    let mut trailer_bytes = [0u8; TRAILER_LEN];
    trailer_bytes.copy_from_slice(&bytes[payload_end..]);
    let actual = blake3::Hash::from_bytes(trailer_bytes);
    if expected != actual {
        return Err(SnapError::ChecksumMismatch);
    }
    Ok((version, &bytes[6..payload_end]))
}

fn encode_with_version(data: &VmSnapshotData, version: u16) -> Result<Vec<u8>, SnapError> {
    let mut enc = Encoder::new(version);
    enc.raw(MAGIC);
    enc.u16(version);
    enc.str(&data.bytecode_hash)?;
    enc.str(&data.hasher_id)?;

    if version == VERSION_V2 || version == VERSION_V3 {
        encode_path_table(&mut enc, &data.path_table)?;
    }

    encode_limits(&mut enc, &data.limits)?;
    enc.bool(data.allow_exec);
    enc.u64(data.fuel_used);
    enc.u64(data.host_calls_used);
    enc.usize_u64(data.output_bytes_used);
    enc.bool(data.finished);

    encode_cap_table(&mut enc, &data.caps)?;
    encode_heap(&mut enc, &data.heap)?;
    enc.vec(&data.frames, encode_call_frame)?;
    enc.vec(&data.const_vals, |e, ov| {
        e.opt(ov, |e, v| encode_value(e, v, 0))
    })?;
    enc.opt(&data.pending_host_call, encode_pending_host_call)?;
    enc.str(&data.stdout)?;
    enc.str(&data.stderr)?;
    enc.vec(&data.fn_fuel_stats, encode_fn_fuel_stats)?;

    let checksum = blake3::hash(&enc.buf);
    enc.raw(checksum.as_bytes());
    Ok(enc.buf)
}

fn decode_payload(
    version: u16,
    payload: &[u8],
    v1_fn_count: usize,
) -> Result<VmSnapshotData, SnapError> {
    let mut dec = Decoder::new(version, payload);
    let bytecode_hash = dec.read_string()?;
    let hasher_id = dec.read_string()?;

    let path_table = match version {
        VERSION_V1 => PathTable::all_vm(v1_fn_count),
        VERSION_V2 | VERSION_V3 => decode_path_table(&mut dec)?,
        other => return Err(SnapError::UnsupportedVersion(other)),
    };

    let limits = decode_limits(&mut dec)?;
    let allow_exec = dec.read_bool()?;
    let fuel_used = dec.read_u64()?;
    let host_calls_used = dec.read_u64()?;
    let output_bytes_used = dec.read_usize_u64()?;
    let finished = dec.read_bool()?;

    let caps = decode_cap_table(&mut dec)?;
    let heap = decode_heap(&mut dec)?;
    let frames = dec.read_vec(decode_call_frame)?;
    let const_vals = dec.read_vec(|d| d.read_opt(|d| decode_value(d, 0)))?;
    let pending_host_call = dec.read_opt(decode_pending_host_call)?;
    let stdout = dec.read_string()?;
    let stderr = dec.read_string()?;
    let fn_fuel_stats = dec.read_vec(decode_fn_fuel_stats)?;

    if dec.remaining() != 0 {
        return Err(SnapError::TrailingBytes(dec.remaining()));
    }

    Ok(VmSnapshotData {
        bytecode_hash,
        hasher_id,
        path_table,
        limits,
        allow_exec,
        fuel_used,
        host_calls_used,
        output_bytes_used,
        caps,
        heap,
        frames,
        const_vals,
        pending_host_call,
        stdout,
        stderr,
        fn_fuel_stats,
        finished,
    })
}

// ── Primitive Encoder & Decoder ──────────────────────────────────────────

struct Encoder {
    version: u16,
    buf: Vec<u8>,
}

impl Encoder {
    fn new(version: u16) -> Self {
        Self {
            version,
            buf: Vec::with_capacity(512),
        }
    }

    fn require_v3(&self) -> Result<(), SnapError> {
        if self.version < VERSION_V3 {
            Err(SnapError::UnsupportedVersion(self.version))
        } else {
            Ok(())
        }
    }

    fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn i8(&mut self, v: i8) {
        self.buf.push(v as u8);
    }

    fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn i16(&mut self, v: i16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn i32(&mut self, v: i32) {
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

    fn len_u32(&mut self, len: usize) -> Result<(), SnapError> {
        let n = u32::try_from(len).map_err(|_| SnapError::LengthOverflow)?;
        self.u32(n);
        Ok(())
    }

    fn bytes(&mut self, bs: &[u8]) -> Result<(), SnapError> {
        if bs.len() > MAX_BYTE_LEN {
            return Err(SnapError::LimitExceeded(format!(
                "byte slice length {} exceeds max {MAX_BYTE_LEN}",
                bs.len()
            )));
        }
        self.len_u32(bs.len())?;
        self.raw(bs);
        Ok(())
    }

    fn str(&mut self, s: &str) -> Result<(), SnapError> {
        self.bytes(s.as_bytes())
    }

    fn opt<T>(
        &mut self,
        val: &Option<T>,
        f: impl FnOnce(&mut Self, &T) -> Result<(), SnapError>,
    ) -> Result<(), SnapError> {
        match val {
            None => {
                self.u8(0);
                Ok(())
            }
            Some(v) => {
                self.u8(1);
                f(self, v)
            }
        }
    }

    fn opt_u64(&mut self, val: Option<u64>) {
        match val {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                self.u64(v);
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

    fn vec<T>(
        &mut self,
        items: &[T],
        mut f: impl FnMut(&mut Self, &T) -> Result<(), SnapError>,
    ) -> Result<(), SnapError> {
        if items.len() > MAX_VEC_ELEMS {
            return Err(SnapError::LimitExceeded(format!(
                "vec length {} exceeds max {MAX_VEC_ELEMS}",
                items.len()
            )));
        }
        self.len_u32(items.len())?;
        for item in items {
            f(self, item)?;
        }
        Ok(())
    }

    fn btree_map<K, V>(
        &mut self,
        map: &BTreeMap<K, V>,
        mut fk: impl FnMut(&mut Self, &K) -> Result<(), SnapError>,
        mut fv: impl FnMut(&mut Self, &V) -> Result<(), SnapError>,
    ) -> Result<(), SnapError> {
        if map.len() > MAX_VEC_ELEMS {
            return Err(SnapError::LimitExceeded(format!(
                "map length {} exceeds max {MAX_VEC_ELEMS}",
                map.len()
            )));
        }
        self.len_u32(map.len())?;
        for (k, v) in map {
            fk(self, k)?;
            fv(self, v)?;
        }
        Ok(())
    }
}

struct Decoder<'a> {
    version: u16,
    data: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn new(version: u16, data: &'a [u8]) -> Self {
        Self {
            version,
            data,
            pos: 0,
        }
    }

    fn require_v3(&self) -> Result<(), SnapError> {
        if self.version < VERSION_V3 {
            Err(SnapError::UnsupportedVersion(self.version))
        } else {
            Ok(())
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn check_depth(depth: usize) -> Result<(), SnapError> {
        if depth > MAX_DEPTH {
            return Err(SnapError::DepthLimitExceeded);
        }
        Ok(())
    }

    fn check_seq_len(&self, len: usize, min_elem_bytes: usize) -> Result<(), SnapError> {
        if len > MAX_VEC_ELEMS {
            return Err(SnapError::LimitExceeded(format!(
                "sequence length {len} exceeds maximum {MAX_VEC_ELEMS}"
            )));
        }
        let min_bytes = len
            .checked_mul(min_elem_bytes)
            .ok_or(SnapError::LengthOverflow)?;
        if min_bytes > self.remaining() {
            return Err(SnapError::UnexpectedEof);
        }
        Ok(())
    }

    fn read_exact(&mut self, n: usize) -> Result<&'a [u8], SnapError> {
        if n > self.remaining() {
            return Err(SnapError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, SnapError> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_i8(&mut self) -> Result<i8, SnapError> {
        Ok(self.read_u8()? as i8)
    }

    fn read_bool(&mut self) -> Result<bool, SnapError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(SnapError::InvalidTag { kind: "bool", tag }),
        }
    }

    fn read_u16(&mut self) -> Result<u16, SnapError> {
        let b = self.read_exact(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_i16(&mut self) -> Result<i16, SnapError> {
        let b = self.read_exact(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, SnapError> {
        let b = self.read_exact(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> Result<i32, SnapError> {
        let b = self.read_exact(4)?;
        Ok(i32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, SnapError> {
        let b = self.read_exact(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> Result<i64, SnapError> {
        let b = self.read_exact(8)?;
        Ok(i64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i128(&mut self) -> Result<i128, SnapError> {
        let b = self.read_exact(16)?;
        Ok(i128::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
            b[13], b[14], b[15],
        ]))
    }

    fn read_u128(&mut self) -> Result<u128, SnapError> {
        let b = self.read_exact(16)?;
        Ok(u128::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
            b[13], b[14], b[15],
        ]))
    }

    fn read_usize_u64(&mut self) -> Result<usize, SnapError> {
        let v = self.read_u64()?;
        usize::try_from(v).map_err(|_| SnapError::LengthOverflow)
    }

    fn read_char(&mut self) -> Result<char, SnapError> {
        let code = self.read_u32()?;
        char::from_u32(code).ok_or(SnapError::InvalidChar(code))
    }

    fn read_f32(&mut self) -> Result<f32, SnapError> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    fn read_f64(&mut self) -> Result<f64, SnapError> {
        Ok(f64::from_bits(self.read_u64()?))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, SnapError> {
        let len = self.read_u32()? as usize;
        if len > MAX_BYTE_LEN {
            return Err(SnapError::LimitExceeded(format!(
                "byte length {len} exceeds max {MAX_BYTE_LEN}"
            )));
        }
        if len > self.remaining() {
            return Err(SnapError::UnexpectedEof);
        }
        let slice = self.read_exact(len)?;
        let mut out = Vec::with_capacity(len.min(MAX_PREALLOC));
        out.extend_from_slice(slice);
        Ok(out)
    }

    fn read_string(&mut self) -> Result<String, SnapError> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| SnapError::InvalidUtf8)
    }

    fn read_opt<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, SnapError>,
    ) -> Result<Option<T>, SnapError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(f(self)?)),
            tag => Err(SnapError::InvalidTag { kind: "Option", tag }),
        }
    }

    fn read_opt_u64(&mut self) -> Result<Option<u64>, SnapError> {
        self.read_opt(Self::read_u64)
    }

    fn read_opt_u32(&mut self) -> Result<Option<u32>, SnapError> {
        self.read_opt(Self::read_u32)
    }

    fn read_vec<T>(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<T, SnapError>,
    ) -> Result<Vec<T>, SnapError> {
        let len = self.read_u32()? as usize;
        self.check_seq_len(len, 1)?;
        let mut out = Vec::with_capacity(len.min(MAX_PREALLOC));
        for _ in 0..len {
            out.push(f(self)?);
        }
        Ok(out)
    }

    fn read_btree_map<K: Ord, V>(
        &mut self,
        mut fk: impl FnMut(&mut Self) -> Result<K, SnapError>,
        mut fv: impl FnMut(&mut Self) -> Result<V, SnapError>,
    ) -> Result<BTreeMap<K, V>, SnapError> {
        let len = self.read_u32()? as usize;
        self.check_seq_len(len, 2)?;
        let mut out = BTreeMap::new();
        for _ in 0..len {
            let k = fk(self)?;
            let v = fv(self)?;
            out.insert(k, v);
        }
        Ok(out)
    }
}

// ── PathTable & Limits & Stats ───────────────────────────────────────────

fn encode_path_table(e: &mut Encoder, pt: &PathTable) -> Result<(), SnapError> {
    e.vec(&pt.modes, |e, mode| {
        e.u8(match mode {
            FnExecMode::Vm => 0,
            FnExecMode::Compiled => 1,
        });
        Ok(())
    })
}

fn decode_path_table(d: &mut Decoder<'_>) -> Result<PathTable, SnapError> {
    let modes = d.read_vec(|d| match d.read_u8()? {
        0 => Ok(FnExecMode::Vm),
        1 => Ok(FnExecMode::Compiled),
        tag => Err(SnapError::InvalidTag {
            kind: "FnExecMode",
            tag,
        }),
    })?;
    Ok(PathTable { modes })
}

fn encode_limits(e: &mut Encoder, l: &VmLimits) -> Result<(), SnapError> {
    e.u64(l.max_fuel);
    e.u64(l.max_memory_bytes);
    e.usize_u64(l.max_recursion_depth);
    e.usize_u64(l.max_output_bytes);
    e.u64(l.default_max_host_calls);
    e.btree_map(
        &l.max_host_calls_per_cap,
        |e, k| e.str(k),
        |e, v| {
            e.u64(*v);
            Ok(())
        },
    )
}

fn decode_limits(d: &mut Decoder<'_>) -> Result<VmLimits, SnapError> {
    Ok(VmLimits {
        max_fuel: d.read_u64()?,
        max_memory_bytes: d.read_u64()?,
        max_recursion_depth: d.read_usize_u64()?,
        max_output_bytes: d.read_usize_u64()?,
        default_max_host_calls: d.read_u64()?,
        max_host_calls_per_cap: d.read_btree_map(Decoder::read_string, Decoder::read_u64)?,
    })
}

fn encode_fn_fuel_stats(e: &mut Encoder, s: &FnFuelStats) -> Result<(), SnapError> {
    e.u32(s.fn_idx);
    e.str(&s.name)?;
    e.u64(s.calls);
    e.u64(s.total_fuel);
    e.u64(s.max_single_call_fuel);
    // Preserve V2/V3 binary format byte-for-byte (legacy fast-path eligibility bool).
    e.bool(false);
    Ok(())
}

fn decode_fn_fuel_stats(d: &mut Decoder<'_>) -> Result<FnFuelStats, SnapError> {
    let fn_idx = d.read_u32()?;
    let name = d.read_string()?;
    let calls = d.read_u64()?;
    let total_fuel = d.read_u64()?;
    let max_single_call_fuel = d.read_u64()?;
    let _legacy_is_pure = d.read_bool()?;
    Ok(FnFuelStats {
        fn_idx,
        name,
        calls,
        total_fuel,
        max_single_call_fuel,
    })
}

// ── Capabilities ─────────────────────────────────────────────────────────

fn encode_cap_table(e: &mut Encoder, caps: &CapTable) -> Result<(), SnapError> {
    e.u32(caps.root_cx.0);
    e.vec(&caps.entries, encode_cap_entry)?;
    e.btree_map(
        &caps.calls_by_capability,
        |e, k| e.str(k),
        |e, v| {
            e.u64(*v);
            Ok(())
        },
    )
}

fn decode_cap_table(d: &mut Decoder<'_>) -> Result<CapTable, SnapError> {
    let root_cx = CapId(d.read_u32()?);
    let entries = d.read_vec(decode_cap_entry)?;
    let calls_by_capability = d.read_btree_map(Decoder::read_string, Decoder::read_u64)?;
    Ok(CapTable {
        entries,
        root_cx,
        calls_by_capability,
    })
}

fn encode_cap_entry(e: &mut Encoder, entry: &CapEntry) -> Result<(), SnapError> {
    match entry {
        CapEntry::Cx {
            repo,
            work,
            agents,
            judge,
            exec,
            transcript,
            clock,
            rand,
            vc,
        } => {
            e.u8(0);
            for cid in [repo, work, agents, judge, exec, transcript, clock, rand, vc] {
                e.u32(cid.0);
            }
        }
        CapEntry::Dir {
            capability,
            root,
            writable,
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(1);
            e.str(capability)?;
            e.str(root)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::FileCap {
            capability,
            root,
            path,
            writable,
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(2);
            e.str(capability)?;
            e.str(root)?;
            e.str(path)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::Agents {
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(3);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::Judge {
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(4);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::Exec {
            allowed,
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(5);
            e.bool(*allowed);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::Transcript {
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(6);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::Clock {
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(7);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::Rand {
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(8);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::AgentHandle { id } => {
            e.u8(9);
            e.str(id)?;
        }
        CapEntry::Vc {
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(10);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::VcRepo {
            repo,
            writable,
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(11);
            e.str(repo)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
        CapEntry::VcTree {
            repo,
            rev,
            root,
            writable,
            max_host_calls,
            host_calls_used,
        } => {
            e.u8(12);
            e.str(repo)?;
            e.str(rev)?;
            e.str(root)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
            e.u64(*host_calls_used);
        }
    }
    Ok(())
}

fn decode_cap_entry(d: &mut Decoder<'_>) -> Result<CapEntry, SnapError> {
    match d.read_u8()? {
        0 => Ok(CapEntry::Cx {
            repo: CapId(d.read_u32()?),
            work: CapId(d.read_u32()?),
            agents: CapId(d.read_u32()?),
            judge: CapId(d.read_u32()?),
            exec: CapId(d.read_u32()?),
            transcript: CapId(d.read_u32()?),
            clock: CapId(d.read_u32()?),
            rand: CapId(d.read_u32()?),
            vc: CapId(d.read_u32()?),
        }),
        1 => Ok(CapEntry::Dir {
            capability: d.read_string()?,
            root: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        2 => Ok(CapEntry::FileCap {
            capability: d.read_string()?,
            root: d.read_string()?,
            path: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        3 => Ok(CapEntry::Agents {
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        4 => Ok(CapEntry::Judge {
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        5 => Ok(CapEntry::Exec {
            allowed: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        6 => Ok(CapEntry::Transcript {
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        7 => Ok(CapEntry::Clock {
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        8 => Ok(CapEntry::Rand {
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        9 => Ok(CapEntry::AgentHandle {
            id: d.read_string()?,
        }),
        10 => Ok(CapEntry::Vc {
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        11 => Ok(CapEntry::VcRepo {
            repo: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        12 => Ok(CapEntry::VcTree {
            repo: d.read_string()?,
            rev: d.read_string()?,
            root: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
            host_calls_used: d.read_u64()?,
        }),
        tag => Err(SnapError::InvalidTag {
            kind: "CapEntry",
            tag,
        }),
    }
}

// ── PendingHostCall & JSON ───────────────────────────────────────────────

fn encode_json_value(e: &mut Encoder, v: &JsonValue, depth: usize) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match v {
        JsonValue::Null => e.u8(0),
        JsonValue::Bool(b) => {
            e.u8(1);
            e.bool(*b);
        }
        JsonValue::Int(i) => {
            e.u8(2);
            e.i64(*i);
        }
        JsonValue::Float(f) => {
            e.u8(3);
            e.f64(*f);
        }
        JsonValue::String(s) => {
            e.u8(4);
            e.str(s)?;
        }
        JsonValue::Array(arr) => {
            e.u8(5);
            e.vec(arr, |e, item| encode_json_value(e, item, depth + 1))?;
        }
        JsonValue::Object(map) => {
            e.u8(6);
            e.btree_map(
                map,
                |e, k| e.str(k),
                |e, val| encode_json_value(e, val, depth + 1),
            )?;
        }
    }
    Ok(())
}

fn decode_json_value(d: &mut Decoder<'_>, depth: usize) -> Result<JsonValue, SnapError> {
    Decoder::check_depth(depth)?;
    match d.read_u8()? {
        0 => Ok(JsonValue::Null),
        1 => Ok(JsonValue::Bool(d.read_bool()?)),
        2 => Ok(JsonValue::Int(d.read_i64()?)),
        3 => Ok(JsonValue::Float(d.read_f64()?)),
        4 => Ok(JsonValue::String(d.read_string()?)),
        5 => Ok(JsonValue::Array(
            d.read_vec(|d| decode_json_value(d, depth + 1))?,
        )),
        6 => Ok(JsonValue::Object(d.read_btree_map(
            Decoder::read_string,
            |d| decode_json_value(d, depth + 1),
        )?)),
        tag => Err(SnapError::InvalidTag {
            kind: "JsonValue",
            tag,
        }),
    }
}

fn encode_pending_host_call(e: &mut Encoder, p: &PendingHostCall) -> Result<(), SnapError> {
    e.u16(p.dst);
    e.str(&p.request.capability)?;
    e.str(&p.request.method)?;
    encode_json_value(e, &p.request.args, 0)?;
    e.opt_u32(p.cap_id.map(|c| c.0));
    encode_pending_host_call_kind(e, &p.kind, 0)
}

fn decode_pending_host_call(d: &mut Decoder<'_>) -> Result<PendingHostCall, SnapError> {
    let dst = d.read_u16()?;
    let capability = d.read_string()?;
    let method = d.read_string()?;
    let args = decode_json_value(d, 0)?;
    let cap_id = d.read_opt_u32()?.map(CapId);
    let kind = decode_pending_host_call_kind(d, 0)?;
    Ok(PendingHostCall {
        dst,
        request: HostCallRequest {
            capability,
            method,
            args,
            payload: Vec::new(),
        },
        cap_id,
        kind,
    })
}

fn encode_pending_host_call_kind(
    e: &mut Encoder,
    kind: &PendingHostCallKind,
    depth: usize,
) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match kind {
        PendingHostCallKind::DirGlob => e.u8(0),
        PendingHostCallKind::DirReadToString => e.u8(1),
        PendingHostCallKind::DirRead => e.u8(2),
        PendingHostCallKind::DirMetadata => e.u8(3),
        PendingHostCallKind::DirExists => e.u8(4),
        PendingHostCallKind::DirReadDir => e.u8(5),
        PendingHostCallKind::DirFile {
            capability,
            root,
            path,
            writable,
            max_host_calls,
        } => {
            e.u8(6);
            e.str(capability)?;
            e.str(root)?;
            e.str(path)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
        }
        PendingHostCallKind::DirSubdir {
            capability,
            root,
            writable,
            max_host_calls,
        } => {
            e.u8(7);
            e.str(capability)?;
            e.str(root)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
        }
        PendingHostCallKind::Unit => e.u8(8),
        PendingHostCallKind::FileReadToString => e.u8(9),
        PendingHostCallKind::FileRead => e.u8(10),
        PendingHostCallKind::AgentsSpawn => e.u8(11),
        PendingHostCallKind::AgentsWait => e.u8(12),
        PendingHostCallKind::AgentsJoinAll { count } => {
            e.u8(13);
            e.usize_u64(*count);
        }
        PendingHostCallKind::AgentsJoinAny { remaining_handles } => {
            e.u8(14);
            e.vec(remaining_handles, |e, c| {
                e.u32(c.0);
                Ok(())
            })?;
        }
        PendingHostCallKind::JudgeAsk => e.u8(15),
        PendingHostCallKind::ExecRun => e.u8(16),
        PendingHostCallKind::TranscriptRead => e.u8(17),
        PendingHostCallKind::TranscriptPropose => e.u8(18),
        PendingHostCallKind::ClockNow => e.u8(19),
        PendingHostCallKind::RandU64 => e.u8(20),
        PendingHostCallKind::RandRange => e.u8(21),
        PendingHostCallKind::RandShuffle {
            rand_cap_id,
            slice_place,
            i,
            len,
        } => {
            e.u8(22);
            e.u32(rand_cap_id.0);
            encode_place(e, slice_place, 0)?;
            e.usize_u64(*i);
            e.usize_u64(*len);
        }
        PendingHostCallKind::VcRepo {
            repo,
            max_host_calls,
        } => {
            e.u8(23);
            e.str(repo)?;
            e.opt_u64(*max_host_calls);
        }
        PendingHostCallKind::VcAt {
            repo,
            rev,
            writable,
            max_host_calls,
        } => {
            e.u8(24);
            e.str(repo)?;
            e.str(rev)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
        }
        PendingHostCallKind::VcSubdir {
            repo,
            rev,
            root,
            writable,
            max_host_calls,
        } => {
            e.u8(25);
            e.str(repo)?;
            e.str(rev)?;
            e.str(root)?;
            e.bool(*writable);
            e.opt_u64(*max_host_calls);
        }
        PendingHostCallKind::VcRead => e.u8(26),
        PendingHostCallKind::VcList => e.u8(27),
        PendingHostCallKind::VcStat => e.u8(28),
        PendingHostCallKind::VcDiff => e.u8(29),
        PendingHostCallKind::VcSearch => e.u8(30),
        PendingHostCallKind::VcLog => e.u8(31),
        PendingHostCallKind::VcBlame => e.u8(32),
        PendingHostCallKind::VcFindings => e.u8(33),
        PendingHostCallKind::VcStatus => e.u8(34),
        PendingHostCallKind::VcCommit => e.u8(35),
        PendingHostCallKind::VcCheck => e.u8(36),
        PendingHostCallKind::VcSubmit => e.u8(37),
        PendingHostCallKind::JoinCapReply {
            future_id,
            join_frame_idx,
            inner,
        } => {
            e.require_v3()?;
            e.u8(38);
            e.u32(future_id.0);
            e.usize_u64(*join_frame_idx);
            encode_pending_host_call_kind(e, inner, depth + 1)?;
        }
        PendingHostCallKind::JudgeCheckCommand => {
            e.require_v3()?;
            e.u8(39);
        }
        PendingHostCallKind::TranscriptStats => {
            e.require_v3()?;
            e.u8(40);
        }
    }
    Ok(())
}

fn decode_pending_host_call_kind(
    d: &mut Decoder<'_>,
    depth: usize,
) -> Result<PendingHostCallKind, SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match d.read_u8()? {
        0 => Ok(PendingHostCallKind::DirGlob),
        1 => Ok(PendingHostCallKind::DirReadToString),
        2 => Ok(PendingHostCallKind::DirRead),
        3 => Ok(PendingHostCallKind::DirMetadata),
        4 => Ok(PendingHostCallKind::DirExists),
        5 => Ok(PendingHostCallKind::DirReadDir),
        6 => Ok(PendingHostCallKind::DirFile {
            capability: d.read_string()?,
            root: d.read_string()?,
            path: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
        }),
        7 => Ok(PendingHostCallKind::DirSubdir {
            capability: d.read_string()?,
            root: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
        }),
        8 => Ok(PendingHostCallKind::Unit),
        9 => Ok(PendingHostCallKind::FileReadToString),
        10 => Ok(PendingHostCallKind::FileRead),
        11 => Ok(PendingHostCallKind::AgentsSpawn),
        12 => Ok(PendingHostCallKind::AgentsWait),
        13 => Ok(PendingHostCallKind::AgentsJoinAll {
            count: d.read_usize_u64()?,
        }),
        14 => Ok(PendingHostCallKind::AgentsJoinAny {
            remaining_handles: d.read_vec(|d| Ok(CapId(d.read_u32()?)))?,
        }),
        15 => Ok(PendingHostCallKind::JudgeAsk),
        16 => Ok(PendingHostCallKind::ExecRun),
        17 => Ok(PendingHostCallKind::TranscriptRead),
        18 => Ok(PendingHostCallKind::TranscriptPropose),
        19 => Ok(PendingHostCallKind::ClockNow),
        20 => Ok(PendingHostCallKind::RandU64),
        21 => Ok(PendingHostCallKind::RandRange),
        22 => Ok(PendingHostCallKind::RandShuffle {
            rand_cap_id: CapId(d.read_u32()?),
            slice_place: decode_place(d, 0)?,
            i: d.read_usize_u64()?,
            len: d.read_usize_u64()?,
        }),
        23 => Ok(PendingHostCallKind::VcRepo {
            repo: d.read_string()?,
            max_host_calls: d.read_opt_u64()?,
        }),
        24 => Ok(PendingHostCallKind::VcAt {
            repo: d.read_string()?,
            rev: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
        }),
        25 => Ok(PendingHostCallKind::VcSubdir {
            repo: d.read_string()?,
            rev: d.read_string()?,
            root: d.read_string()?,
            writable: d.read_bool()?,
            max_host_calls: d.read_opt_u64()?,
        }),
        26 => Ok(PendingHostCallKind::VcRead),
        27 => Ok(PendingHostCallKind::VcList),
        28 => Ok(PendingHostCallKind::VcStat),
        29 => Ok(PendingHostCallKind::VcDiff),
        30 => Ok(PendingHostCallKind::VcSearch),
        31 => Ok(PendingHostCallKind::VcLog),
        32 => Ok(PendingHostCallKind::VcBlame),
        33 => Ok(PendingHostCallKind::VcFindings),
        34 => Ok(PendingHostCallKind::VcStatus),
        35 => Ok(PendingHostCallKind::VcCommit),
        36 => Ok(PendingHostCallKind::VcCheck),
        37 => Ok(PendingHostCallKind::VcSubmit),
        38 => {
            d.require_v3()?;
            Ok(PendingHostCallKind::JoinCapReply {
                future_id: HeapId(d.read_u32()?),
                join_frame_idx: d.read_usize_u64()?,
                inner: Box::new(decode_pending_host_call_kind(d, depth + 1)?),
            })
        }
        39 => {
            d.require_v3()?;
            Ok(PendingHostCallKind::JudgeCheckCommand)
        }
        40 => {
            d.require_v3()?;
            Ok(PendingHostCallKind::TranscriptStats)
        }
        tag => Err(SnapError::InvalidTag {
            kind: "PendingHostCallKind",
            tag,
        }),
    }
}

// ── Values, Places, Keys ─────────────────────────────────────────────────

fn encode_ordering(e: &mut Encoder, o: OrderingVal) {
    e.u8(match o {
        OrderingVal::Less => 0,
        OrderingVal::Equal => 1,
        OrderingVal::Greater => 2,
    });
}

fn decode_ordering(d: &mut Decoder<'_>) -> Result<OrderingVal, SnapError> {
    match d.read_u8()? {
        0 => Ok(OrderingVal::Less),
        1 => Ok(OrderingVal::Equal),
        2 => Ok(OrderingVal::Greater),
        tag => Err(SnapError::InvalidTag {
            kind: "OrderingVal",
            tag,
        }),
    }
}

fn encode_diff_tag(e: &mut Encoder, t: DiffTagVal) {
    e.u8(match t {
        DiffTagVal::Equal => 0,
        DiffTagVal::Delete => 1,
        DiffTagVal::Insert => 2,
    });
}

fn decode_diff_tag(d: &mut Decoder<'_>) -> Result<DiffTagVal, SnapError> {
    match d.read_u8()? {
        0 => Ok(DiffTagVal::Equal),
        1 => Ok(DiffTagVal::Delete),
        2 => Ok(DiffTagVal::Insert),
        tag => Err(SnapError::InvalidTag {
            kind: "DiffTagVal",
            tag,
        }),
    }
}

fn encode_cap_ty_kind(e: &mut Encoder, k: CapTyKind) -> Result<(), SnapError> {
    let tag = match k {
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
        CapTyKind::JudgeQuestion => {
            e.require_v3()?;
            33
        }
        CapTyKind::JudgeAnswer => {
            e.require_v3()?;
            34
        }
        CapTyKind::JudgeResponse => {
            e.require_v3()?;
            35
        }
        CapTyKind::CommandCheckMetadata => {
            e.require_v3()?;
            36
        }
        CapTyKind::CommandCheckResult => {
            e.require_v3()?;
            37
        }
        CapTyKind::ExecOpts => {
            e.require_v3()?;
            38
        }
        CapTyKind::TranscriptTurn => {
            e.require_v3()?;
            39
        }
        CapTyKind::TranscriptProposeResult => {
            e.require_v3()?;
            40
        }
        CapTyKind::TranscriptStats => {
            e.require_v3()?;
            41
        }
    };
    e.u8(tag);
    Ok(())
}

fn decode_cap_ty_kind(d: &mut Decoder<'_>) -> Result<CapTyKind, SnapError> {
    match d.read_u8()? {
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
        33 => {
            d.require_v3()?;
            Ok(CapTyKind::JudgeQuestion)
        }
        34 => {
            d.require_v3()?;
            Ok(CapTyKind::JudgeAnswer)
        }
        35 => {
            d.require_v3()?;
            Ok(CapTyKind::JudgeResponse)
        }
        36 => {
            d.require_v3()?;
            Ok(CapTyKind::CommandCheckMetadata)
        }
        37 => {
            d.require_v3()?;
            Ok(CapTyKind::CommandCheckResult)
        }
        38 => {
            d.require_v3()?;
            Ok(CapTyKind::ExecOpts)
        }
        39 => {
            d.require_v3()?;
            Ok(CapTyKind::TranscriptTurn)
        }
        40 => {
            d.require_v3()?;
            Ok(CapTyKind::TranscriptProposeResult)
        }
        41 => {
            d.require_v3()?;
            Ok(CapTyKind::TranscriptStats)
        }
        tag => Err(SnapError::InvalidTag {
            kind: "CapTyKind",
            tag,
        }),
    }
}

fn encode_scalar_ty(e: &mut Encoder, ty: ScalarTy) -> Result<(), SnapError> {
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
        ScalarTy::I8 => {
            e.require_v3()?;
            11
        }
        ScalarTy::I16 => {
            e.require_v3()?;
            12
        }
        ScalarTy::I128 => {
            e.require_v3()?;
            13
        }
        ScalarTy::Isize => {
            e.require_v3()?;
            14
        }
        ScalarTy::U16 => {
            e.require_v3()?;
            15
        }
        ScalarTy::U128 => {
            e.require_v3()?;
            16
        }
        ScalarTy::F32 => {
            e.require_v3()?;
            17
        }
    };
    e.u8(tag);
    Ok(())
}

fn decode_scalar_ty(d: &mut Decoder<'_>) -> Result<ScalarTy, SnapError> {
    match d.read_u8()? {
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
        11 => {
            d.require_v3()?;
            Ok(ScalarTy::I8)
        }
        12 => {
            d.require_v3()?;
            Ok(ScalarTy::I16)
        }
        13 => {
            d.require_v3()?;
            Ok(ScalarTy::I128)
        }
        14 => {
            d.require_v3()?;
            Ok(ScalarTy::Isize)
        }
        15 => {
            d.require_v3()?;
            Ok(ScalarTy::U16)
        }
        16 => {
            d.require_v3()?;
            Ok(ScalarTy::U128)
        }
        17 => {
            d.require_v3()?;
            Ok(ScalarTy::F32)
        }
        tag => Err(SnapError::InvalidTag {
            kind: "ScalarTy",
            tag,
        }),
    }
}

fn encode_place_root(e: &mut Encoder, r: &PlaceRoot) {
    match r {
        PlaceRoot::Local { frame_idx, reg } => {
            e.u8(0);
            e.usize_u64(*frame_idx);
            e.u16(*reg);
        }
        PlaceRoot::Heap(hid) => {
            e.u8(1);
            e.u32(hid.0);
        }
        PlaceRoot::StaticStr(idx) => {
            e.u8(2);
            e.u32(*idx);
        }
        PlaceRoot::StaticBytes(idx) => {
            e.u8(3);
            e.u32(*idx);
        }
        PlaceRoot::StaticJsonNull => e.u8(4),
    }
}

fn decode_place_root(d: &mut Decoder<'_>) -> Result<PlaceRoot, SnapError> {
    match d.read_u8()? {
        0 => Ok(PlaceRoot::Local {
            frame_idx: d.read_usize_u64()?,
            reg: d.read_u16()?,
        }),
        1 => Ok(PlaceRoot::Heap(HeapId(d.read_u32()?))),
        2 => Ok(PlaceRoot::StaticStr(d.read_u32()?)),
        3 => Ok(PlaceRoot::StaticBytes(d.read_u32()?)),
        4 => Ok(PlaceRoot::StaticJsonNull),
        tag => Err(SnapError::InvalidTag {
            kind: "PlaceRoot",
            tag,
        }),
    }
}

fn encode_projection(e: &mut Encoder, p: &Projection, depth: usize) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match p {
        Projection::Field(idx) => {
            e.u8(0);
            e.usize_u64(*idx);
        }
        Projection::ClosureCapture(idx) => {
            e.u8(1);
            e.usize_u64(*idx);
        }
        Projection::CapField(name) => {
            e.u8(2);
            e.str(name)?;
        }
        Projection::Index(idx) => {
            e.u8(3);
            e.usize_u64(*idx);
        }
        Projection::MapKey(vk) => {
            e.u8(4);
            encode_value_key(e, vk, depth + 1)?;
        }
        Projection::MapEntryKey(vk) => {
            e.u8(5);
            encode_value_key(e, vk, depth + 1)?;
        }
        Projection::JsonKey(k) => {
            e.u8(6);
            e.str(k)?;
        }
        Projection::SliceRange { start, end } => {
            e.u8(7);
            e.usize_u64(*start);
            e.usize_u64(*end);
        }
        Projection::AsBytes => e.u8(8),
        Projection::Deref => e.u8(9),
        Projection::IterPendingItem => e.u8(10),
        Projection::IterPeekedItem => e.u8(11),
        Projection::UserIterState => {
            e.require_v3()?;
            e.u8(12);
        }
        Projection::SuccessorsCurItem => {
            e.require_v3()?;
            e.u8(13);
        }
    }
    Ok(())
}

fn decode_projection(d: &mut Decoder<'_>, depth: usize) -> Result<Projection, SnapError> {
    Decoder::check_depth(depth)?;
    match d.read_u8()? {
        0 => Ok(Projection::Field(d.read_usize_u64()?)),
        1 => Ok(Projection::ClosureCapture(d.read_usize_u64()?)),
        2 => Ok(Projection::CapField(d.read_string()?)),
        3 => Ok(Projection::Index(d.read_usize_u64()?)),
        4 => Ok(Projection::MapKey(decode_value_key(d, depth + 1)?)),
        5 => Ok(Projection::MapEntryKey(decode_value_key(d, depth + 1)?)),
        6 => Ok(Projection::JsonKey(d.read_string()?)),
        7 => Ok(Projection::SliceRange {
            start: d.read_usize_u64()?,
            end: d.read_usize_u64()?,
        }),
        8 => Ok(Projection::AsBytes),
        9 => Ok(Projection::Deref),
        10 => Ok(Projection::IterPendingItem),
        11 => Ok(Projection::IterPeekedItem),
        12 => {
            d.require_v3()?;
            Ok(Projection::UserIterState)
        }
        13 => {
            d.require_v3()?;
            Ok(Projection::SuccessorsCurItem)
        }
        tag => Err(SnapError::InvalidTag {
            kind: "Projection",
            tag,
        }),
    }
}

fn encode_place(e: &mut Encoder, place: &Place, depth: usize) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    encode_place_root(e, &place.root);
    e.vec(&place.proj, |e, p| encode_projection(e, p, depth + 1))?;
    e.bool(place.is_mut);
    Ok(())
}

fn decode_place(d: &mut Decoder<'_>, depth: usize) -> Result<Place, SnapError> {
    Decoder::check_depth(depth)?;
    let root = decode_place_root(d)?;
    let proj = d.read_vec(|d| decode_projection(d, depth + 1))?;
    let is_mut = d.read_bool()?;
    Ok(Place { root, proj, is_mut })
}

fn encode_value(e: &mut Encoder, val: &Value, depth: usize) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match val {
        Value::Unit => e.u8(0),
        Value::Bool(b) => {
            e.u8(1);
            e.bool(*b);
        }
        Value::Char(c) => {
            e.u8(2);
            e.char(*c);
        }
        Value::I32(v) => {
            e.u8(3);
            e.i32(*v);
        }
        Value::I64(v) => {
            e.u8(4);
            e.i64(*v);
        }
        Value::U8(v) => {
            e.u8(5);
            e.u8(*v);
        }
        Value::U32(v) => {
            e.u8(6);
            e.u32(*v);
        }
        Value::U64(v) => {
            e.u8(7);
            e.u64(*v);
        }
        Value::Usize(v) => {
            e.u8(8);
            e.u64(*v);
        }
        Value::F64(v) => {
            e.u8(9);
            e.f64(*v);
        }
        Value::Ordering(o) => {
            e.u8(10);
            encode_ordering(e, *o);
        }
        Value::DiffTag(t) => {
            e.u8(11);
            encode_diff_tag(e, *t);
        }
        Value::FnPtr(idx) => {
            e.u8(12);
            e.u32(*idx);
        }
        Value::Cap(cid) => {
            e.u8(13);
            e.u32(cid.0);
        }
        Value::Heap(hid) => {
            e.u8(14);
            e.u32(hid.0);
        }
        Value::Ref(p) => {
            e.u8(15);
            encode_place(e, p, depth + 1)?;
        }
        Value::I8(v) => {
            e.require_v3()?;
            e.u8(16);
            e.i8(*v);
        }
        Value::I16(v) => {
            e.require_v3()?;
            e.u8(17);
            e.i16(*v);
        }
        Value::I128(v) => {
            e.require_v3()?;
            e.u8(18);
            e.i128(*v);
        }
        Value::Isize(v) => {
            e.require_v3()?;
            e.u8(19);
            e.i64(*v);
        }
        Value::U16(v) => {
            e.require_v3()?;
            e.u8(20);
            e.u16(*v);
        }
        Value::U128(v) => {
            e.require_v3()?;
            e.u8(21);
            e.u128(*v);
        }
        Value::F32(v) => {
            e.require_v3()?;
            e.u8(22);
            e.f32(*v);
        }
        Value::FmtAlignment(a) => {
            e.require_v3()?;
            e.u8(23);
            e.u8(*a);
        }
        Value::FmtError => {
            e.require_v3()?;
            e.u8(24);
        }
        Value::Rc(hid) => {
            e.require_v3()?;
            e.u8(25);
            e.u32(hid.0);
        }
        Value::Weak(opt_hid) => {
            e.require_v3()?;
            e.u8(26);
            e.opt(opt_hid, |e, h| {
                e.u32(h.0);
                Ok(())
            })?;
        }
        Value::RefGuard(ghid) => {
            e.require_v3()?;
            e.u8(27);
            e.u32(ghid.0);
        }
    }
    Ok(())
}

fn decode_value(d: &mut Decoder<'_>, depth: usize) -> Result<Value, SnapError> {
    Decoder::check_depth(depth)?;
    match d.read_u8()? {
        0 => Ok(Value::Unit),
        1 => Ok(Value::Bool(d.read_bool()?)),
        2 => Ok(Value::Char(d.read_char()?)),
        3 => Ok(Value::I32(d.read_i32()?)),
        4 => Ok(Value::I64(d.read_i64()?)),
        5 => Ok(Value::U8(d.read_u8()?)),
        6 => Ok(Value::U32(d.read_u32()?)),
        7 => Ok(Value::U64(d.read_u64()?)),
        8 => Ok(Value::Usize(d.read_u64()?)),
        9 => Ok(Value::F64(d.read_f64()?)),
        10 => Ok(Value::Ordering(decode_ordering(d)?)),
        11 => Ok(Value::DiffTag(decode_diff_tag(d)?)),
        12 => Ok(Value::FnPtr(d.read_u32()?)),
        13 => Ok(Value::Cap(CapId(d.read_u32()?))),
        14 => Ok(Value::Heap(HeapId(d.read_u32()?))),
        15 => Ok(Value::Ref(decode_place(d, depth + 1)?)),
        16 => {
            d.require_v3()?;
            Ok(Value::I8(d.read_i8()?))
        }
        17 => {
            d.require_v3()?;
            Ok(Value::I16(d.read_i16()?))
        }
        18 => {
            d.require_v3()?;
            Ok(Value::I128(d.read_i128()?))
        }
        19 => {
            d.require_v3()?;
            Ok(Value::Isize(d.read_i64()?))
        }
        20 => {
            d.require_v3()?;
            Ok(Value::U16(d.read_u16()?))
        }
        21 => {
            d.require_v3()?;
            Ok(Value::U128(d.read_u128()?))
        }
        22 => {
            d.require_v3()?;
            Ok(Value::F32(d.read_f32()?))
        }
        23 => {
            d.require_v3()?;
            Ok(Value::FmtAlignment(d.read_u8()?))
        }
        24 => {
            d.require_v3()?;
            Ok(Value::FmtError)
        }
        25 => {
            d.require_v3()?;
            Ok(Value::Rc(HeapId(d.read_u32()?)))
        }
        26 => {
            d.require_v3()?;
            Ok(Value::Weak(d.read_opt(|d| Ok(HeapId(d.read_u32()?)))?))
        }
        27 => {
            d.require_v3()?;
            Ok(Value::RefGuard(HeapId(d.read_u32()?)))
        }
        tag => Err(SnapError::InvalidTag { kind: "Value", tag }),
    }
}

fn encode_value_key(e: &mut Encoder, vk: &ValueKey, depth: usize) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match vk {
        ValueKey::Unit => e.u8(0),
        ValueKey::Bool(b) => {
            e.u8(1);
            e.bool(*b);
        }
        ValueKey::Char(c) => {
            e.u8(2);
            e.char(*c);
        }
        ValueKey::I32(v) => {
            e.u8(3);
            e.i32(*v);
        }
        ValueKey::I64(v) => {
            e.u8(4);
            e.i64(*v);
        }
        ValueKey::U8(v) => {
            e.u8(5);
            e.u8(*v);
        }
        ValueKey::U32(v) => {
            e.u8(6);
            e.u32(*v);
        }
        ValueKey::U64(v) => {
            e.u8(7);
            e.u64(*v);
        }
        ValueKey::Usize(v) => {
            e.u8(8);
            e.u64(*v);
        }
        ValueKey::String(s) => {
            e.u8(9);
            e.str(s)?;
        }
        ValueKey::Ordering(o) => {
            e.u8(10);
            encode_ordering(e, *o);
        }
        ValueKey::DiffTag(t) => {
            e.u8(11);
            encode_diff_tag(e, *t);
        }
        ValueKey::Tuple(elems) => {
            e.u8(12);
            e.vec(elems, |e, k| encode_value_key(e, k, depth + 1))?;
        }
        ValueKey::Array(elems) => {
            e.u8(13);
            e.vec(elems, |e, k| encode_value_key(e, k, depth + 1))?;
        }
        ValueKey::Vec(elems) => {
            e.u8(14);
            e.vec(elems, |e, k| encode_value_key(e, k, depth + 1))?;
        }
        ValueKey::Option(opt) => {
            e.u8(15);
            e.opt(opt, |e, k| encode_value_key(e, k, depth + 1))?;
        }
        ValueKey::Result(res) => {
            e.u8(16);
            match res {
                Ok(v) => {
                    e.u8(0);
                    encode_value_key(e, v, depth + 1)?;
                }
                Err(err) => {
                    e.u8(1);
                    encode_value_key(e, err, depth + 1)?;
                }
            }
        }
        ValueKey::Struct { struct_id, fields } => {
            e.u8(17);
            e.u32(*struct_id);
            e.vec(fields, |e, k| encode_value_key(e, k, depth + 1))?;
        }
        ValueKey::Enum {
            enum_id,
            variant_idx,
            fields,
        } => {
            e.u8(18);
            e.u32(*enum_id);
            e.usize_u64(*variant_idx);
            e.vec(fields, |e, k| encode_value_key(e, k, depth + 1))?;
        }
        ValueKey::RegexMatch { start, end, text } => {
            e.u8(19);
            e.u64(*start);
            e.u64(*end);
            e.str(text)?;
        }
        ValueKey::DiffLine { tag, value } => {
            e.u8(20);
            encode_diff_tag(e, *tag);
            e.str(value)?;
        }
        ValueKey::CapStruct { kind, fields } => {
            e.u8(21);
            encode_cap_ty_kind(e, *kind)?;
            e.btree_map(
                fields,
                |e, k| e.str(k),
                |e, v| encode_value_key(e, v, depth + 1),
            )?;
        }
        ValueKey::I8(v) => {
            e.require_v3()?;
            e.u8(22);
            e.i8(*v);
        }
        ValueKey::I16(v) => {
            e.require_v3()?;
            e.u8(23);
            e.i16(*v);
        }
        ValueKey::I128(v) => {
            e.require_v3()?;
            e.u8(24);
            e.i128(*v);
        }
        ValueKey::Isize(v) => {
            e.require_v3()?;
            e.u8(25);
            e.i64(*v);
        }
        ValueKey::U16(v) => {
            e.require_v3()?;
            e.u8(26);
            e.u16(*v);
        }
        ValueKey::U128(v) => {
            e.require_v3()?;
            e.u8(27);
            e.u128(*v);
        }
        ValueKey::FmtAlignment(a) => {
            e.require_v3()?;
            e.u8(28);
            e.u8(*a);
        }
        ValueKey::FmtError => {
            e.require_v3()?;
            e.u8(29);
        }
    }
    Ok(())
}

fn decode_value_key(d: &mut Decoder<'_>, depth: usize) -> Result<ValueKey, SnapError> {
    Decoder::check_depth(depth)?;
    match d.read_u8()? {
        0 => Ok(ValueKey::Unit),
        1 => Ok(ValueKey::Bool(d.read_bool()?)),
        2 => Ok(ValueKey::Char(d.read_char()?)),
        3 => Ok(ValueKey::I32(d.read_i32()?)),
        4 => Ok(ValueKey::I64(d.read_i64()?)),
        5 => Ok(ValueKey::U8(d.read_u8()?)),
        6 => Ok(ValueKey::U32(d.read_u32()?)),
        7 => Ok(ValueKey::U64(d.read_u64()?)),
        8 => Ok(ValueKey::Usize(d.read_u64()?)),
        9 => Ok(ValueKey::String(d.read_string()?)),
        10 => Ok(ValueKey::Ordering(decode_ordering(d)?)),
        11 => Ok(ValueKey::DiffTag(decode_diff_tag(d)?)),
        12 => Ok(ValueKey::Tuple(
            d.read_vec(|d| decode_value_key(d, depth + 1))?,
        )),
        13 => Ok(ValueKey::Array(
            d.read_vec(|d| decode_value_key(d, depth + 1))?,
        )),
        14 => Ok(ValueKey::Vec(
            d.read_vec(|d| decode_value_key(d, depth + 1))?,
        )),
        15 => Ok(ValueKey::Option(
            d.read_opt(|d| Ok(Box::new(decode_value_key(d, depth + 1)?)))?,
        )),
        16 => {
            let res = match d.read_u8()? {
                0 => Ok(Box::new(decode_value_key(d, depth + 1)?)),
                1 => Err(Box::new(decode_value_key(d, depth + 1)?)),
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "ValueKey::Result",
                        tag,
                    });
                }
            };
            Ok(ValueKey::Result(res))
        }
        17 => Ok(ValueKey::Struct {
            struct_id: d.read_u32()?,
            fields: d.read_vec(|d| decode_value_key(d, depth + 1))?,
        }),
        18 => Ok(ValueKey::Enum {
            enum_id: d.read_u32()?,
            variant_idx: d.read_usize_u64()?,
            fields: d.read_vec(|d| decode_value_key(d, depth + 1))?,
        }),
        19 => Ok(ValueKey::RegexMatch {
            start: d.read_u64()?,
            end: d.read_u64()?,
            text: d.read_string()?,
        }),
        20 => Ok(ValueKey::DiffLine {
            tag: decode_diff_tag(d)?,
            value: d.read_string()?,
        }),
        21 => Ok(ValueKey::CapStruct {
            kind: decode_cap_ty_kind(d)?,
            fields: d.read_btree_map(Decoder::read_string, |d| decode_value_key(d, depth + 1))?,
        }),
        22 => {
            d.require_v3()?;
            Ok(ValueKey::I8(d.read_i8()?))
        }
        23 => {
            d.require_v3()?;
            Ok(ValueKey::I16(d.read_i16()?))
        }
        24 => {
            d.require_v3()?;
            Ok(ValueKey::I128(d.read_i128()?))
        }
        25 => {
            d.require_v3()?;
            Ok(ValueKey::Isize(d.read_i64()?))
        }
        26 => {
            d.require_v3()?;
            Ok(ValueKey::U16(d.read_u16()?))
        }
        27 => {
            d.require_v3()?;
            Ok(ValueKey::U128(d.read_u128()?))
        }
        28 => {
            d.require_v3()?;
            Ok(ValueKey::FmtAlignment(d.read_u8()?))
        }
        29 => {
            d.require_v3()?;
            Ok(ValueKey::FmtError)
        }
        tag => Err(SnapError::InvalidTag {
            kind: "ValueKey",
            tag,
        }),
    }
}

// ── MeteredHeap & HeapObj ────────────────────────────────────────────────

fn encode_heap(e: &mut Encoder, heap: &MeteredHeap) -> Result<(), SnapError> {
    e.u64(heap.used_bytes);
    e.u64(heap.peak_bytes);
    e.u64(heap.max_memory_bytes);
    // Explicit free_list slot (always empty in current MeteredHeap)
    e.u32(0);
    e.vec(&heap.slots, encode_heap_slot)
}

fn decode_heap(d: &mut Decoder<'_>) -> Result<MeteredHeap, SnapError> {
    let used_bytes = d.read_u64()?;
    let peak_bytes = d.read_u64()?;
    let max_memory_bytes = d.read_u64()?;
    let free_list = d.read_vec(Decoder::read_u32)?;
    if !free_list.is_empty() {
        return Err(SnapError::InvalidFormat(
            "non-empty heap free_list is not supported".into(),
        ));
    }
    let slots = d.read_vec(decode_heap_slot)?;
    Ok(MeteredHeap {
        slots,
        used_bytes,
        peak_bytes,
        max_memory_bytes,
    })
}

fn encode_heap_slot(e: &mut Encoder, slot: &HeapSlot) -> Result<(), SnapError> {
    e.u64(slot.byte_cost);
    encode_heap_obj(e, &slot.obj)
}

fn decode_heap_slot(d: &mut Decoder<'_>) -> Result<HeapSlot, SnapError> {
    let byte_cost = d.read_u64()?;
    let obj = decode_heap_obj(d)?;
    Ok(HeapSlot { obj, byte_cost })
}

fn encode_heap_obj(e: &mut Encoder, obj: &HeapObj) -> Result<(), SnapError> {
    match obj {
        HeapObj::String(s) => {
            e.u8(0);
            e.str(s)?;
        }
        HeapObj::Tuple(elems) => {
            e.u8(1);
            e.vec(elems, |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::Array(elems) => {
            e.u8(2);
            e.vec(elems, |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::Vec(elems) => {
            e.u8(3);
            e.vec(elems, |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::Struct { struct_id, fields } => {
            e.u8(4);
            e.u32(*struct_id);
            e.vec(fields, |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::Enum {
            enum_id,
            variant_idx,
            fields,
        } => {
            e.u8(5);
            e.u32(*enum_id);
            e.usize_u64(*variant_idx);
            e.vec(fields, |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::CapStruct { kind, fields } => {
            e.u8(6);
            encode_cap_ty_kind(e, *kind)?;
            e.btree_map(fields, |e, k| e.str(k), |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::Grant(g) => {
            e.u8(7);
            match g {
                GrantVal::Dir {
                    capability,
                    root,
                    writable,
                } => {
                    e.u8(0);
                    e.str(capability)?;
                    e.str(root)?;
                    e.bool(*writable);
                }
                GrantVal::File {
                    capability,
                    path,
                    writable,
                } => {
                    e.u8(1);
                    e.str(capability)?;
                    e.str(path)?;
                    e.bool(*writable);
                }
                GrantVal::Vc {
                    repo,
                    rev,
                    root,
                    writable,
                } => {
                    e.u8(2);
                    e.str(repo)?;
                    e.opt(rev, |e, s| e.str(s))?;
                    e.str(root)?;
                    e.bool(*writable);
                }
            }
        }
        HeapObj::Box(v) => {
            e.u8(8);
            encode_value(e, v, 0)?;
        }
        HeapObj::DynTrait { vtable_id, box_hid } => {
            e.u8(9);
            e.u32(*vtable_id);
            e.u32(box_hid.0);
        }
        HeapObj::Option(opt) => {
            e.u8(10);
            e.opt(opt, |e, v| encode_value(e, v, 0))?;
        }
        HeapObj::Result(res) => {
            e.u8(11);
            match res {
                Ok(v) => {
                    e.u8(0);
                    encode_value(e, v, 0)?;
                }
                Err(err) => {
                    e.u8(1);
                    encode_value(e, err, 0)?;
                }
            }
        }
        HeapObj::Range {
            start,
            end,
            inclusive,
        } => {
            e.u8(12);
            e.opt(start, |e, v| encode_value(e, v, 0))?;
            e.opt(end, |e, v| encode_value(e, v, 0))?;
            e.bool(*inclusive);
        }
        HeapObj::BTreeMap(m) => {
            e.u8(13);
            e.btree_map(
                m,
                |e, k| encode_value_key(e, k, 0),
                |e, (kv, vv)| {
                    encode_value(e, kv, 0)?;
                    encode_value(e, vv, 0)
                },
            )?;
        }
        HeapObj::BTreeSet(s) => {
            e.u8(14);
            e.btree_map(
                s,
                |e, k| encode_value_key(e, k, 0),
                |e, kv| encode_value(e, kv, 0),
            )?;
        }
        HeapObj::HashMap(m) => {
            e.u8(15);
            e.len_u32(m.len())?;
            for (k, (kv, vv)) in m.iter() {
                encode_value_key(e, k, 0)?;
                encode_value(e, kv, 0)?;
                encode_value(e, vv, 0)?;
            }
        }
        HeapObj::HashSet(s) => {
            e.u8(16);
            e.len_u32(s.len())?;
            for (k, kv) in s.iter() {
                encode_value_key(e, k, 0)?;
                encode_value(e, kv, 0)?;
            }
        }
        HeapObj::MapEntry {
            map_hid,
            key_val,
            key,
            is_btree,
        } => {
            e.u8(17);
            e.u32(map_hid.0);
            encode_value(e, key_val, 0)?;
            encode_value_key(e, key, 0)?;
            e.bool(*is_btree);
        }
        HeapObj::Json(jr) => {
            e.u8(18);
            match jr {
                JsonRepr::Null => e.u8(0),
                JsonRepr::Bool(b) => {
                    e.u8(1);
                    e.bool(*b);
                }
                JsonRepr::Int(i) => {
                    e.u8(2);
                    e.i64(*i);
                }
                JsonRepr::Float(f) => {
                    e.u8(3);
                    e.f64(*f);
                }
                JsonRepr::String(hid) => {
                    e.u8(4);
                    e.u32(hid.0);
                }
                JsonRepr::Array(hid) => {
                    e.u8(5);
                    e.u32(hid.0);
                }
                JsonRepr::Object(hid) => {
                    e.u8(6);
                    e.u32(hid.0);
                }
            }
        }
        HeapObj::Regex(re) => {
            e.u8(19);
            e.str(&re.pattern)?;
        }
        HeapObj::RegexMatch { start, end, text } => {
            e.u8(20);
            e.u64(*start);
            e.u64(*end);
            e.u32(text.0);
        }
        HeapObj::Captures { groups } => {
            e.u8(21);
            e.vec(groups, |e, g| {
                e.opt_u32(g.map(|h| h.0));
                Ok(())
            })?;
        }
        HeapObj::DiffLine { tag, value } => {
            e.u8(22);
            encode_diff_tag(e, *tag);
            e.u32(value.0);
        }
        HeapObj::TineError { variant, message } => {
            e.u8(23);
            e.str(variant)?;
            e.u32(message.0);
        }
        HeapObj::Closure { fn_idx, captures } => {
            e.u8(24);
            e.u32(*fn_idx);
            e.vec(captures, encode_closure_capture)?;
        }
        HeapObj::Iter(node) => {
            e.u8(25);
            encode_iter_node(e, node)?;
        }
        HeapObj::Formatter(st) => {
            e.require_v3()?;
            e.u8(26);
            encode_fmt_state(e, st)?;
        }
        HeapObj::DebugBuilder(st) => {
            e.require_v3()?;
            e.u8(27);
            encode_debug_builder_state(e, st)?;
        }
        HeapObj::DynError(v) => {
            e.require_v3()?;
            e.u8(28);
            encode_value(e, v, 0)?;
        }
        HeapObj::RcBox { val, strong, weak } => {
            e.require_v3()?;
            e.u8(29);
            e.opt(val, |e, v| encode_value(e, v, 0))?;
            e.usize_u64(*strong);
            e.usize_u64(*weak);
        }
        HeapObj::RefCell { val, borrow_state } => {
            e.require_v3()?;
            e.u8(30);
            encode_value(e, val, 0)?;
            e.i64(*borrow_state);
        }
        HeapObj::RefGuard {
            cell_hid,
            is_mut,
            active,
        } => {
            e.require_v3()?;
            e.u8(31);
            e.u32(cell_hid.0);
            e.bool(*is_mut);
            e.bool(*active);
        }
        HeapObj::Cell(val) => {
            e.require_v3()?;
            e.u8(32);
            encode_value(e, val, 0)?;
        }
        HeapObj::BorrowError => {
            e.require_v3()?;
            e.u8(33);
        }
        HeapObj::BorrowMutError => {
            e.require_v3()?;
            e.u8(34);
        }
        HeapObj::Future(state) => {
            e.require_v3()?;
            e.u8(35);
            encode_future_state(e, state, 0)?;
        }
    }
    Ok(())
}

fn encode_closure_capture(e: &mut Encoder, c: &ClosureCapture) -> Result<(), SnapError> {
    match c {
        ClosureCapture::Owned(v) => {
            e.u8(0);
            encode_value(e, v, 0)?;
        }
        ClosureCapture::Ref(p) => {
            e.u8(1);
            encode_place(e, p, 0)?;
        }
    }
    Ok(())
}

fn decode_closure_capture(d: &mut Decoder<'_>) -> Result<ClosureCapture, SnapError> {
    match d.read_u8()? {
        0 => Ok(ClosureCapture::Owned(decode_value(d, 0)?)),
        1 => Ok(ClosureCapture::Ref(decode_place(d, 0)?)),
        tag => Err(SnapError::InvalidTag {
            kind: "ClosureCapture",
            tag,
        }),
    }
}

fn encode_future_state(
    e: &mut Encoder,
    state: &FutureState,
    depth: usize,
) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match state {
        FutureState::PendingFn {
            fn_idx,
            captures,
            args,
        } => {
            e.u8(0);
            e.u32(*fn_idx);
            e.vec(captures, encode_closure_capture)?;
            e.vec(args, |e, v| encode_value(e, v, 0))?;
        }
        FutureState::PendingCapCall {
            receiver,
            cap_type,
            method,
            host_method,
            args,
        } => {
            e.u8(1);
            e.opt(receiver, |e, v| encode_value(e, v, 0))?;
            e.str(cap_type)?;
            e.str(method)?;
            e.opt(host_method, |e, s| e.str(s))?;
            e.vec(args, |e, v| encode_value(e, v, 0))?;
        }
        FutureState::Suspended {
            base_frame_idx,
            frames,
        } => {
            e.u8(2);
            e.usize_u64(*base_frame_idx);
            e.vec(frames, |e, f| encode_call_frame_depth(e, f, depth + 1))?;
        }
        FutureState::AwaitingCapReply => e.u8(3),
        FutureState::Ready(v) => {
            e.u8(4);
            encode_value(e, v, 0)?;
        }
        FutureState::Completed => e.u8(5),
    }
    Ok(())
}

fn decode_future_state(d: &mut Decoder<'_>, depth: usize) -> Result<FutureState, SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    match d.read_u8()? {
        0 => Ok(FutureState::PendingFn {
            fn_idx: d.read_u32()?,
            captures: d.read_vec(decode_closure_capture)?,
            args: d.read_vec(|d| decode_value(d, 0))?,
        }),
        1 => Ok(FutureState::PendingCapCall {
            receiver: d.read_opt(|d| decode_value(d, 0))?,
            cap_type: d.read_string()?,
            method: d.read_string()?,
            host_method: d.read_opt(Decoder::read_string)?,
            args: d.read_vec(|d| decode_value(d, 0))?,
        }),
        2 => Ok(FutureState::Suspended {
            base_frame_idx: d.read_usize_u64()?,
            frames: d.read_vec(|d| decode_call_frame_depth(d, depth + 1))?,
        }),
        3 => Ok(FutureState::AwaitingCapReply),
        4 => Ok(FutureState::Ready(decode_value(d, 0)?)),
        5 => Ok(FutureState::Completed),
        tag => Err(SnapError::InvalidTag {
            kind: "FutureState",
            tag,
        }),
    }
}

fn decode_heap_obj(d: &mut Decoder<'_>) -> Result<HeapObj, SnapError> {
    match d.read_u8()? {
        0 => Ok(HeapObj::String(d.read_string()?)),
        1 => Ok(HeapObj::Tuple(d.read_vec(|d| decode_value(d, 0))?)),
        2 => Ok(HeapObj::Array(d.read_vec(|d| decode_value(d, 0))?)),
        3 => Ok(HeapObj::Vec(d.read_vec(|d| decode_value(d, 0))?)),
        4 => Ok(HeapObj::Struct {
            struct_id: d.read_u32()?,
            fields: d.read_vec(|d| decode_value(d, 0))?,
        }),
        5 => Ok(HeapObj::Enum {
            enum_id: d.read_u32()?,
            variant_idx: d.read_usize_u64()?,
            fields: d.read_vec(|d| decode_value(d, 0))?,
        }),
        6 => Ok(HeapObj::CapStruct {
            kind: decode_cap_ty_kind(d)?,
            fields: d.read_btree_map(Decoder::read_string, |d| decode_value(d, 0))?,
        }),
        7 => {
            let grant = match d.read_u8()? {
                0 => GrantVal::Dir {
                    capability: d.read_string()?,
                    root: d.read_string()?,
                    writable: d.read_bool()?,
                },
                1 => GrantVal::File {
                    capability: d.read_string()?,
                    path: d.read_string()?,
                    writable: d.read_bool()?,
                },
                2 => GrantVal::Vc {
                    repo: d.read_string()?,
                    rev: d.read_opt(Decoder::read_string)?,
                    root: d.read_string()?,
                    writable: d.read_bool()?,
                },
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "GrantVal",
                        tag,
                    });
                }
            };
            Ok(HeapObj::Grant(grant))
        }
        8 => Ok(HeapObj::Box(decode_value(d, 0)?)),
        9 => Ok(HeapObj::DynTrait {
            vtable_id: d.read_u32()?,
            box_hid: HeapId(d.read_u32()?),
        }),
        10 => Ok(HeapObj::Option(d.read_opt(|d| decode_value(d, 0))?)),
        11 => {
            let res = match d.read_u8()? {
                0 => Ok(decode_value(d, 0)?),
                1 => Err(decode_value(d, 0)?),
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "HeapObj::Result",
                        tag,
                    });
                }
            };
            Ok(HeapObj::Result(res))
        }
        12 => Ok(HeapObj::Range {
            start: d.read_opt(|d| decode_value(d, 0))?,
            end: d.read_opt(|d| decode_value(d, 0))?,
            inclusive: d.read_bool()?,
        }),
        13 => Ok(HeapObj::BTreeMap(d.read_btree_map(
            |d| decode_value_key(d, 0),
            |d| Ok((decode_value(d, 0)?, decode_value(d, 0)?)),
        )?)),
        14 => Ok(HeapObj::BTreeSet(
            d.read_btree_map(|d| decode_value_key(d, 0), |d| decode_value(d, 0))?,
        )),
        15 => {
            let len = d.read_u32()? as usize;
            d.check_seq_len(len, 3)?;
            let mut map = DetHashMap::with_capacity(len.min(MAX_PREALLOC));
            for _ in 0..len {
                let k = decode_value_key(d, 0)?;
                let kv = decode_value(d, 0)?;
                let vv = decode_value(d, 0)?;
                map.insert(k, (kv, vv));
            }
            Ok(HeapObj::HashMap(map))
        }
        16 => {
            let len = d.read_u32()? as usize;
            d.check_seq_len(len, 2)?;
            let mut set = DetHashMap::with_capacity(len.min(MAX_PREALLOC));
            for _ in 0..len {
                let k = decode_value_key(d, 0)?;
                let kv = decode_value(d, 0)?;
                set.insert(k, kv);
            }
            Ok(HeapObj::HashSet(set))
        }
        17 => Ok(HeapObj::MapEntry {
            map_hid: HeapId(d.read_u32()?),
            key_val: decode_value(d, 0)?,
            key: decode_value_key(d, 0)?,
            is_btree: d.read_bool()?,
        }),
        18 => {
            let jr = match d.read_u8()? {
                0 => JsonRepr::Null,
                1 => JsonRepr::Bool(d.read_bool()?),
                2 => JsonRepr::Int(d.read_i64()?),
                3 => JsonRepr::Float(d.read_f64()?),
                4 => JsonRepr::String(HeapId(d.read_u32()?)),
                5 => JsonRepr::Array(HeapId(d.read_u32()?)),
                6 => JsonRepr::Object(HeapId(d.read_u32()?)),
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "JsonRepr",
                        tag,
                    });
                }
            };
            Ok(HeapObj::Json(jr))
        }
        19 => {
            let pattern = d.read_string()?;
            let inner =
                regex::Regex::new(&pattern).map_err(|e| SnapError::InvalidRegex(e.to_string()))?;
            Ok(HeapObj::Regex(CompiledRegex { pattern, inner }))
        }
        20 => Ok(HeapObj::RegexMatch {
            start: d.read_u64()?,
            end: d.read_u64()?,
            text: HeapId(d.read_u32()?),
        }),
        21 => Ok(HeapObj::Captures {
            groups: d.read_vec(|d| Ok(d.read_opt_u32()?.map(HeapId)))?,
        }),
        22 => Ok(HeapObj::DiffLine {
            tag: decode_diff_tag(d)?,
            value: HeapId(d.read_u32()?),
        }),
        23 => Ok(HeapObj::TineError {
            variant: d.read_string()?,
            message: HeapId(d.read_u32()?),
        }),
        24 => Ok(HeapObj::Closure {
            fn_idx: d.read_u32()?,
            captures: d.read_vec(decode_closure_capture)?,
        }),
        25 => Ok(HeapObj::Iter(decode_iter_node(d)?)),
        26 => {
            d.require_v3()?;
            Ok(HeapObj::Formatter(decode_fmt_state(d)?))
        }
        27 => {
            d.require_v3()?;
            Ok(HeapObj::DebugBuilder(decode_debug_builder_state(d)?))
        }
        28 => {
            d.require_v3()?;
            Ok(HeapObj::DynError(decode_value(d, 0)?))
        }
        29 => {
            d.require_v3()?;
            Ok(HeapObj::RcBox {
                val: d.read_opt(|d| decode_value(d, 0))?,
                strong: d.read_usize_u64()?,
                weak: d.read_usize_u64()?,
            })
        }
        30 => {
            d.require_v3()?;
            Ok(HeapObj::RefCell {
                val: decode_value(d, 0)?,
                borrow_state: d.read_i64()?,
            })
        }
        31 => {
            d.require_v3()?;
            Ok(HeapObj::RefGuard {
                cell_hid: HeapId(d.read_u32()?),
                is_mut: d.read_bool()?,
                active: d.read_bool()?,
            })
        }
        32 => {
            d.require_v3()?;
            Ok(HeapObj::Cell(decode_value(d, 0)?))
        }
        33 => {
            d.require_v3()?;
            Ok(HeapObj::BorrowError)
        }
        34 => {
            d.require_v3()?;
            Ok(HeapObj::BorrowMutError)
        }
        35 => {
            d.require_v3()?;
            Ok(HeapObj::Future(decode_future_state(d, 0)?))
        }
        tag => Err(SnapError::InvalidTag {
            kind: "HeapObj",
            tag,
        }),
    }
}

// ── Iterators ────────────────────────────────────────────────────────────

fn encode_str_slice_ref(e: &mut Encoder, s: &StrSliceRef) {
    encode_place_root(e, &s.root);
    e.usize_u64(s.base_start);
    e.usize_u64(s.base_end);
}

fn decode_str_slice_ref(d: &mut Decoder<'_>) -> Result<StrSliceRef, SnapError> {
    Ok(StrSliceRef {
        root: decode_place_root(d)?,
        base_start: d.read_usize_u64()?,
        base_end: d.read_usize_u64()?,
    })
}

fn encode_slice_root_kind(e: &mut Encoder, k: &SliceRootKind) {
    match k {
        SliceRootKind::HeapVec(hid) => {
            e.u8(0);
            e.u32(hid.0);
        }
        SliceRootKind::HeapArray(hid) => {
            e.u8(1);
            e.u32(hid.0);
        }
        SliceRootKind::StaticBytes(idx) => {
            e.u8(2);
            e.u32(*idx);
        }
        SliceRootKind::HeapStrBytes(hid) => {
            e.u8(3);
            e.u32(hid.0);
        }
        SliceRootKind::StaticStrBytes(idx) => {
            e.u8(4);
            e.u32(*idx);
        }
    }
}

fn decode_slice_root_kind(d: &mut Decoder<'_>) -> Result<SliceRootKind, SnapError> {
    match d.read_u8()? {
        0 => Ok(SliceRootKind::HeapVec(HeapId(d.read_u32()?))),
        1 => Ok(SliceRootKind::HeapArray(HeapId(d.read_u32()?))),
        2 => Ok(SliceRootKind::StaticBytes(d.read_u32()?)),
        3 => Ok(SliceRootKind::HeapStrBytes(HeapId(d.read_u32()?))),
        4 => Ok(SliceRootKind::StaticStrBytes(d.read_u32()?)),
        tag => Err(SnapError::InvalidTag {
            kind: "SliceRootKind",
            tag,
        }),
    }
}

fn encode_str_pat(e: &mut Encoder, p: &StrPat) -> Result<(), SnapError> {
    match p {
        StrPat::Char(c) => {
            e.u8(0);
            e.char(*c);
        }
        StrPat::Str(s) => {
            e.u8(1);
            e.str(s)?;
        }
    }
    Ok(())
}

fn decode_str_pat(d: &mut Decoder<'_>) -> Result<StrPat, SnapError> {
    match d.read_u8()? {
        0 => Ok(StrPat::Char(d.read_char()?)),
        1 => Ok(StrPat::Str(d.read_string()?)),
        tag => Err(SnapError::InvalidTag {
            kind: "StrPat",
            tag,
        }),
    }
}

fn encode_iter_node(e: &mut Encoder, node: &IterNode) -> Result<(), SnapError> {
    match node {
        IterNode::SliceIter {
            source,
            base_start,
            front,
            back,
            is_mut,
        } => {
            e.u8(0);
            encode_slice_root_kind(e, source);
            e.usize_u64(*base_start);
            e.usize_u64(*front);
            e.usize_u64(*back);
            e.bool(*is_mut);
        }
        IterNode::SliceWindows {
            source,
            base_start,
            len,
            size,
            front,
            back,
        } => {
            e.u8(1);
            encode_slice_root_kind(e, source);
            e.usize_u64(*base_start);
            e.usize_u64(*len);
            e.usize_u64(*size);
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::SliceChunks {
            source,
            base_start,
            len,
            size,
            front,
            back,
        } => {
            e.u8(2);
            encode_slice_root_kind(e, source);
            e.usize_u64(*base_start);
            e.usize_u64(*len);
            e.usize_u64(*size);
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::VecIntoIter { items, front, back } => {
            e.u8(3);
            e.vec(items, |e, v| encode_value(e, v, 0))?;
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::StrChars { src, front, back } => {
            e.u8(4);
            encode_str_slice_ref(e, src);
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::StrBytes { src, front, back } => {
            e.u8(5);
            encode_str_slice_ref(e, src);
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::StrLines { src, front, back } => {
            e.u8(6);
            encode_str_slice_ref(e, src);
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::StrSplit {
            src,
            pat,
            pos,
            finished,
            empty_stage,
        } => {
            e.u8(7);
            encode_str_slice_ref(e, src);
            encode_str_pat(e, pat)?;
            e.usize_u64(*pos);
            e.bool(*finished);
            e.u8(*empty_stage);
        }
        IterNode::StrRsplit {
            src,
            pat,
            end,
            finished,
            empty_stage,
        } => {
            e.u8(8);
            encode_str_slice_ref(e, src);
            encode_str_pat(e, pat)?;
            e.usize_u64(*end);
            e.bool(*finished);
            e.u8(*empty_stage);
        }
        IterNode::StrSplitWhitespace { src, front, back } => {
            e.u8(9);
            encode_str_slice_ref(e, src);
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::MapIter {
            map_hid,
            keys,
            front,
            back,
            is_btree,
            kind,
        } => {
            e.u8(10);
            e.u32(map_hid.0);
            e.vec(keys, |e, k| encode_value_key(e, k, 0))?;
            e.usize_u64(*front);
            e.usize_u64(*back);
            e.bool(*is_btree);
            e.u8(match kind {
                MapIterKind::Iter => 0,
                MapIterKind::IterMut => 1,
                MapIterKind::Keys => 2,
                MapIterKind::Values => 3,
                MapIterKind::ValuesMut => 4,
            });
        }
        IterNode::MapIntoIter {
            entries,
            front,
            back,
            kind,
        } => {
            e.u8(11);
            e.vec(entries, |e, (k, v)| {
                encode_value(e, k, 0)?;
                encode_value(e, v, 0)
            })?;
            e.usize_u64(*front);
            e.usize_u64(*back);
            e.u8(match kind {
                MapIntoKind::Entries => 0,
                MapIntoKind::Keys => 1,
                MapIntoKind::Values => 2,
            });
        }
        IterNode::SetIter {
            set_hid,
            keys,
            front,
            back,
            is_btree,
        } => {
            e.u8(12);
            e.u32(set_hid.0);
            e.vec(keys, |e, k| encode_value_key(e, k, 0))?;
            e.usize_u64(*front);
            e.usize_u64(*back);
            e.bool(*is_btree);
        }
        IterNode::SetIntoIter { items, front, back } => {
            e.u8(13);
            e.vec(items, |e, v| encode_value(e, v, 0))?;
            e.usize_u64(*front);
            e.usize_u64(*back);
        }
        IterNode::OptionIter {
            opt_hid,
            yielded,
            is_mut,
        } => {
            e.u8(14);
            e.u32(opt_hid.0);
            e.bool(*yielded);
            e.bool(*is_mut);
        }
        IterNode::OptionIntoIter { item } => {
            e.u8(15);
            e.opt(item, |e, v| encode_value(e, v, 0))?;
        }
        IterNode::Range {
            cur_front,
            cur_back,
            ty,
            empty,
        } => {
            e.u8(16);
            e.i128(*cur_front);
            e.i128(*cur_back);
            encode_scalar_ty(e, *ty)?;
            e.bool(*empty);
        }
        IterNode::Map { inner, func } => {
            e.u8(17);
            e.u32(inner.0);
            encode_value(e, func, 0)?;
        }
        IterNode::Filter {
            inner,
            pred,
            pending_item,
        } => {
            e.u8(18);
            e.u32(inner.0);
            encode_value(e, pred, 0)?;
            e.opt(pending_item, |e, v| encode_value(e, v, 0))?;
        }
        IterNode::FilterMap { inner, func } => {
            e.u8(19);
            e.u32(inner.0);
            encode_value(e, func, 0)?;
        }
        IterNode::FlatMap {
            inner,
            func,
            current_sub,
        } => {
            e.u8(20);
            e.u32(inner.0);
            encode_value(e, func, 0)?;
            e.opt_u32(current_sub.map(|h| h.0));
        }
        IterNode::Flatten { inner, current_sub } => {
            e.u8(21);
            e.u32(inner.0);
            e.opt_u32(current_sub.map(|h| h.0));
        }
        IterNode::Enumerate { inner, count } => {
            e.u8(22);
            e.u32(inner.0);
            e.usize_u64(*count);
        }
        IterNode::Zip { left, right } => {
            e.u8(23);
            e.u32(left.0);
            e.u32(right.0);
        }
        IterNode::Chain {
            first,
            second,
            first_done,
            second_done,
        } => {
            e.u8(24);
            e.u32(first.0);
            e.u32(second.0);
            e.bool(*first_done);
            e.bool(*second_done);
        }
        IterNode::Take { inner, remaining } => {
            e.u8(25);
            e.u32(inner.0);
            e.usize_u64(*remaining);
        }
        IterNode::Skip { inner, remaining } => {
            e.u8(26);
            e.u32(inner.0);
            e.usize_u64(*remaining);
        }
        IterNode::Rev { inner } => {
            e.u8(27);
            e.u32(inner.0);
        }
        IterNode::Peekable { inner, peeked } => {
            e.u8(28);
            e.u32(inner.0);
            e.opt(peeked, |e, inner_opt| {
                e.opt(inner_opt, |e, v| encode_value(e, v, 0))
            })?;
        }
        IterNode::Copied { inner } => {
            e.u8(29);
            e.u32(inner.0);
        }
        IterNode::Cloned { inner } => {
            e.u8(30);
            e.u32(inner.0);
        }
        IterNode::Inspect {
            inner,
            func,
            pending_item,
        } => {
            e.u8(31);
            e.u32(inner.0);
            encode_value(e, func, 0)?;
            e.opt(pending_item, |e, v| encode_value(e, v, 0))?;
        }
        IterNode::Once { item } => {
            e.require_v3()?;
            e.u8(32);
            e.opt(item, |e, v| encode_value(e, v, 0))?;
        }
        IterNode::Repeat { item } => {
            e.require_v3()?;
            e.u8(33);
            encode_value(e, item, 0)?;
        }
        IterNode::Empty => {
            e.require_v3()?;
            e.u8(34);
        }
        IterNode::FromFn { closure } => {
            e.require_v3()?;
            e.u8(35);
            encode_value(e, closure, 0)?;
        }
        IterNode::Successors {
            next,
            cur_item,
            func,
        } => {
            e.require_v3()?;
            e.u8(36);
            e.opt(next, |e, v| encode_value(e, v, 0))?;
            e.opt(cur_item, |e, v| encode_value(e, v, 0))?;
            encode_value(e, func, 0)?;
        }
        IterNode::UserIter {
            state,
            next_fn,
            next_back_fn,
            len_fn,
        } => {
            e.require_v3()?;
            e.u8(37);
            encode_value(e, state, 0)?;
            e.u32(*next_fn);
            e.opt_u32(*next_back_fn);
            e.opt_u32(*len_fn);
        }
    }
    Ok(())
}

fn decode_iter_node(d: &mut Decoder<'_>) -> Result<IterNode, SnapError> {
    match d.read_u8()? {
        0 => Ok(IterNode::SliceIter {
            source: decode_slice_root_kind(d)?,
            base_start: d.read_usize_u64()?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
            is_mut: d.read_bool()?,
        }),
        1 => Ok(IterNode::SliceWindows {
            source: decode_slice_root_kind(d)?,
            base_start: d.read_usize_u64()?,
            len: d.read_usize_u64()?,
            size: d.read_usize_u64()?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        2 => Ok(IterNode::SliceChunks {
            source: decode_slice_root_kind(d)?,
            base_start: d.read_usize_u64()?,
            len: d.read_usize_u64()?,
            size: d.read_usize_u64()?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        3 => Ok(IterNode::VecIntoIter {
            items: d.read_vec(|d| decode_value(d, 0))?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        4 => Ok(IterNode::StrChars {
            src: decode_str_slice_ref(d)?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        5 => Ok(IterNode::StrBytes {
            src: decode_str_slice_ref(d)?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        6 => Ok(IterNode::StrLines {
            src: decode_str_slice_ref(d)?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        7 => Ok(IterNode::StrSplit {
            src: decode_str_slice_ref(d)?,
            pat: decode_str_pat(d)?,
            pos: d.read_usize_u64()?,
            finished: d.read_bool()?,
            empty_stage: d.read_u8()?,
        }),
        8 => Ok(IterNode::StrRsplit {
            src: decode_str_slice_ref(d)?,
            pat: decode_str_pat(d)?,
            end: d.read_usize_u64()?,
            finished: d.read_bool()?,
            empty_stage: d.read_u8()?,
        }),
        9 => Ok(IterNode::StrSplitWhitespace {
            src: decode_str_slice_ref(d)?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        10 => Ok(IterNode::MapIter {
            map_hid: HeapId(d.read_u32()?),
            keys: d.read_vec(|d| decode_value_key(d, 0))?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
            is_btree: d.read_bool()?,
            kind: match d.read_u8()? {
                0 => MapIterKind::Iter,
                1 => MapIterKind::IterMut,
                2 => MapIterKind::Keys,
                3 => MapIterKind::Values,
                4 => MapIterKind::ValuesMut,
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "MapIterKind",
                        tag,
                    });
                }
            },
        }),
        11 => Ok(IterNode::MapIntoIter {
            entries: d.read_vec(|d| Ok((decode_value(d, 0)?, decode_value(d, 0)?)))?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
            kind: match d.read_u8()? {
                0 => MapIntoKind::Entries,
                1 => MapIntoKind::Keys,
                2 => MapIntoKind::Values,
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "MapIntoKind",
                        tag,
                    });
                }
            },
        }),
        12 => Ok(IterNode::SetIter {
            set_hid: HeapId(d.read_u32()?),
            keys: d.read_vec(|d| decode_value_key(d, 0))?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
            is_btree: d.read_bool()?,
        }),
        13 => Ok(IterNode::SetIntoIter {
            items: d.read_vec(|d| decode_value(d, 0))?,
            front: d.read_usize_u64()?,
            back: d.read_usize_u64()?,
        }),
        14 => Ok(IterNode::OptionIter {
            opt_hid: HeapId(d.read_u32()?),
            yielded: d.read_bool()?,
            is_mut: d.read_bool()?,
        }),
        15 => Ok(IterNode::OptionIntoIter {
            item: d.read_opt(|d| decode_value(d, 0))?,
        }),
        16 => Ok(IterNode::Range {
            cur_front: d.read_i128()?,
            cur_back: d.read_i128()?,
            ty: decode_scalar_ty(d)?,
            empty: d.read_bool()?,
        }),
        17 => Ok(IterNode::Map {
            inner: HeapId(d.read_u32()?),
            func: decode_value(d, 0)?,
        }),
        18 => Ok(IterNode::Filter {
            inner: HeapId(d.read_u32()?),
            pred: decode_value(d, 0)?,
            pending_item: d.read_opt(|d| decode_value(d, 0))?,
        }),
        19 => Ok(IterNode::FilterMap {
            inner: HeapId(d.read_u32()?),
            func: decode_value(d, 0)?,
        }),
        20 => Ok(IterNode::FlatMap {
            inner: HeapId(d.read_u32()?),
            func: decode_value(d, 0)?,
            current_sub: d.read_opt_u32()?.map(HeapId),
        }),
        21 => Ok(IterNode::Flatten {
            inner: HeapId(d.read_u32()?),
            current_sub: d.read_opt_u32()?.map(HeapId),
        }),
        22 => Ok(IterNode::Enumerate {
            inner: HeapId(d.read_u32()?),
            count: d.read_usize_u64()?,
        }),
        23 => Ok(IterNode::Zip {
            left: HeapId(d.read_u32()?),
            right: HeapId(d.read_u32()?),
        }),
        24 => Ok(IterNode::Chain {
            first: HeapId(d.read_u32()?),
            second: HeapId(d.read_u32()?),
            first_done: d.read_bool()?,
            second_done: d.read_bool()?,
        }),
        25 => Ok(IterNode::Take {
            inner: HeapId(d.read_u32()?),
            remaining: d.read_usize_u64()?,
        }),
        26 => Ok(IterNode::Skip {
            inner: HeapId(d.read_u32()?),
            remaining: d.read_usize_u64()?,
        }),
        27 => Ok(IterNode::Rev {
            inner: HeapId(d.read_u32()?),
        }),
        28 => Ok(IterNode::Peekable {
            inner: HeapId(d.read_u32()?),
            peeked: d.read_opt(|d| d.read_opt(|d| decode_value(d, 0)))?,
        }),
        29 => Ok(IterNode::Copied {
            inner: HeapId(d.read_u32()?),
        }),
        30 => Ok(IterNode::Cloned {
            inner: HeapId(d.read_u32()?),
        }),
        31 => Ok(IterNode::Inspect {
            inner: HeapId(d.read_u32()?),
            func: decode_value(d, 0)?,
            pending_item: d.read_opt(|d| decode_value(d, 0))?,
        }),
        32 => {
            d.require_v3()?;
            Ok(IterNode::Once {
                item: d.read_opt(|d| decode_value(d, 0))?,
            })
        }
        33 => {
            d.require_v3()?;
            Ok(IterNode::Repeat {
                item: decode_value(d, 0)?,
            })
        }
        34 => {
            d.require_v3()?;
            Ok(IterNode::Empty)
        }
        35 => {
            d.require_v3()?;
            Ok(IterNode::FromFn {
                closure: decode_value(d, 0)?,
            })
        }
        36 => {
            d.require_v3()?;
            Ok(IterNode::Successors {
                next: d.read_opt(|d| decode_value(d, 0))?,
                cur_item: d.read_opt(|d| decode_value(d, 0))?,
                func: decode_value(d, 0)?,
            })
        }
        37 => {
            d.require_v3()?;
            Ok(IterNode::UserIter {
                state: decode_value(d, 0)?,
                next_fn: d.read_u32()?,
                next_back_fn: d.read_opt_u32()?,
                len_fn: d.read_opt_u32()?,
            })
        }
        tag => Err(SnapError::InvalidTag {
            kind: "IterNode",
            tag,
        }),
    }
}

fn encode_iter_eval_state(e: &mut Encoder, state: &IterEvalState) -> Result<(), SnapError> {
    match &state.target {
        IterFinishTarget::WriteIterNext { dst_opt } => {
            e.u8(0);
            e.u16(*dst_opt);
        }
        IterFinishTarget::WritePeek {
            peekable_id,
            dst_opt,
        } => {
            e.u8(1);
            e.u32(peekable_id.0);
            e.u16(*dst_opt);
        }
        IterFinishTarget::FeedFormat => {
            e.require_v3()?;
            e.u8(2);
        }
    }
    e.vec(&state.stack, encode_iter_frame)?;
    e.opt(&state.pending_value, |e, inner| {
        e.opt(inner, |e, v| encode_value(e, v, 0))
    })
}

fn decode_iter_eval_state(d: &mut Decoder<'_>) -> Result<IterEvalState, SnapError> {
    let target = match d.read_u8()? {
        0 => IterFinishTarget::WriteIterNext {
            dst_opt: d.read_u16()?,
        },
        1 => IterFinishTarget::WritePeek {
            peekable_id: HeapId(d.read_u32()?),
            dst_opt: d.read_u16()?,
        },
        2 => {
            d.require_v3()?;
            IterFinishTarget::FeedFormat
        }
        tag => {
            return Err(SnapError::InvalidTag {
                kind: "IterFinishTarget",
                tag,
            });
        }
    };
    let stack = d.read_vec(decode_iter_frame)?;
    let pending_value = d.read_opt(|d| d.read_opt(|d| decode_value(d, 0)))?;
    Ok(IterEvalState {
        target,
        stack,
        pending_value,
    })
}

fn encode_iter_frame(e: &mut Encoder, frame: &IterFrame) -> Result<(), SnapError> {
    e.u32(frame.iter_id.0);
    e.bool(frame.reverse);
    match &frame.phase {
        IterFramePhase::Start => e.u8(0),
        IterFramePhase::ForwardResult => e.u8(1),
        IterFramePhase::TakeWait => e.u8(2),
        IterFramePhase::SkipWait => e.u8(3),
        IterFramePhase::EnumerateWait => e.u8(4),
        IterFramePhase::CopiedWait => e.u8(5),
        IterFramePhase::ClonedWait => e.u8(6),
        IterFramePhase::ChainFirstWait => e.u8(7),
        IterFramePhase::ChainSecondWait => e.u8(8),
        IterFramePhase::ZipLeftWait => e.u8(9),
        IterFramePhase::ZipWaitRight { left_item } => {
            e.u8(10);
            encode_value(e, left_item, 0)?;
        }
        IterFramePhase::MapWaitInput => e.u8(11),
        IterFramePhase::MapWaitClosure => e.u8(12),
        IterFramePhase::FilterWaitInput => e.u8(13),
        IterFramePhase::FilterWaitPred => e.u8(14),
        IterFramePhase::FilterMapWaitInput => e.u8(15),
        IterFramePhase::FilterMapWaitClosure => e.u8(16),
        IterFramePhase::InspectWaitInput => e.u8(17),
        IterFramePhase::InspectWaitClosure => e.u8(18),
        IterFramePhase::FlattenWaitOuter => e.u8(19),
        IterFramePhase::FlattenWaitSub => e.u8(20),
        IterFramePhase::FlatMapWaitOuter => e.u8(21),
        IterFramePhase::FlatMapWaitClosure => e.u8(22),
        IterFramePhase::FlatMapWaitSub => e.u8(23),
        IterFramePhase::FromFnWaitClosure => {
            e.require_v3()?;
            e.u8(24);
        }
        IterFramePhase::SuccessorsWaitClosure => {
            e.require_v3()?;
            e.u8(25);
        }
        IterFramePhase::UserIterWait => {
            e.require_v3()?;
            e.u8(26);
        }
    }
    Ok(())
}

fn decode_iter_frame(d: &mut Decoder<'_>) -> Result<IterFrame, SnapError> {
    let iter_id = HeapId(d.read_u32()?);
    let reverse = d.read_bool()?;
    let phase = match d.read_u8()? {
        0 => IterFramePhase::Start,
        1 => IterFramePhase::ForwardResult,
        2 => IterFramePhase::TakeWait,
        3 => IterFramePhase::SkipWait,
        4 => IterFramePhase::EnumerateWait,
        5 => IterFramePhase::CopiedWait,
        6 => IterFramePhase::ClonedWait,
        7 => IterFramePhase::ChainFirstWait,
        8 => IterFramePhase::ChainSecondWait,
        9 => IterFramePhase::ZipLeftWait,
        10 => IterFramePhase::ZipWaitRight {
            left_item: decode_value(d, 0)?,
        },
        11 => IterFramePhase::MapWaitInput,
        12 => IterFramePhase::MapWaitClosure,
        13 => IterFramePhase::FilterWaitInput,
        14 => IterFramePhase::FilterWaitPred,
        15 => IterFramePhase::FilterMapWaitInput,
        16 => IterFramePhase::FilterMapWaitClosure,
        17 => IterFramePhase::InspectWaitInput,
        18 => IterFramePhase::InspectWaitClosure,
        19 => IterFramePhase::FlattenWaitOuter,
        20 => IterFramePhase::FlattenWaitSub,
        21 => IterFramePhase::FlatMapWaitOuter,
        22 => IterFramePhase::FlatMapWaitClosure,
        23 => IterFramePhase::FlatMapWaitSub,
        24 => {
            d.require_v3()?;
            IterFramePhase::FromFnWaitClosure
        }
        25 => {
            d.require_v3()?;
            IterFramePhase::SuccessorsWaitClosure
        }
        26 => {
            d.require_v3()?;
            IterFramePhase::UserIterWait
        }
        tag => {
            return Err(SnapError::InvalidTag {
                kind: "IterFramePhase",
                tag,
            });
        }
    };
    Ok(IterFrame {
        iter_id,
        reverse,
        phase,
    })
}

// ── CallFrame, ReturnTarget, Sort States ─────────────────────────────────

fn encode_mut_slice_target(e: &mut Encoder, t: &MutSliceTarget) {
    e.u32(t.hid.0);
    e.usize_u64(t.start);
    e.usize_u64(t.end);
}

fn decode_mut_slice_target(d: &mut Decoder<'_>) -> Result<MutSliceTarget, SnapError> {
    Ok(MutSliceTarget {
        hid: HeapId(d.read_u32()?),
        start: d.read_usize_u64()?,
        end: d.read_usize_u64()?,
    })
}

fn encode_sort_by_state(e: &mut Encoder, s: &SortByState) -> Result<(), SnapError> {
    e.u16(s.dst);
    encode_mut_slice_target(e, &s.target);
    encode_value(e, &s.closure, 0)?;
    e.u32(s.items_hid.0);
    e.usize_u64(s.len);
    e.vec(&s.indices, |e, v| {
        e.usize_u64(*v);
        Ok(())
    })?;
    e.vec(&s.scratch, |e, v| {
        e.usize_u64(*v);
        Ok(())
    })?;
    e.usize_u64(s.width);
    e.usize_u64(s.start);
    e.usize_u64(s.mid);
    e.usize_u64(s.end);
    e.usize_u64(s.i);
    e.usize_u64(s.j);
    e.usize_u64(s.k);
    e.u8(match s.phase {
        SortByPhase::InitRun => 0,
        SortByPhase::WaitCmp => 1,
    });
    e.opt(&s.last_cmp, |e, o| {
        encode_ordering(e, *o);
        Ok(())
    })
}

fn decode_sort_by_state(d: &mut Decoder<'_>) -> Result<SortByState, SnapError> {
    Ok(SortByState {
        dst: d.read_u16()?,
        target: decode_mut_slice_target(d)?,
        closure: decode_value(d, 0)?,
        items_hid: HeapId(d.read_u32()?),
        len: d.read_usize_u64()?,
        indices: d.read_vec(Decoder::read_usize_u64)?,
        scratch: d.read_vec(Decoder::read_usize_u64)?,
        width: d.read_usize_u64()?,
        start: d.read_usize_u64()?,
        mid: d.read_usize_u64()?,
        end: d.read_usize_u64()?,
        i: d.read_usize_u64()?,
        j: d.read_usize_u64()?,
        k: d.read_usize_u64()?,
        phase: match d.read_u8()? {
            0 => SortByPhase::InitRun,
            1 => SortByPhase::WaitCmp,
            tag => {
                return Err(SnapError::InvalidTag {
                    kind: "SortByPhase",
                    tag,
                });
            }
        },
        last_cmp: d.read_opt(decode_ordering)?,
    })
}

fn encode_sort_key_state(e: &mut Encoder, s: &SortKeyState) -> Result<(), SnapError> {
    e.u16(s.dst);
    encode_mut_slice_target(e, &s.target);
    encode_value(e, &s.closure, 0)?;
    e.u32(s.items_hid.0);
    e.usize_u64(s.len);
    e.usize_u64(s.next_idx);
    e.vec(&s.keys, |e, v| encode_value(e, v, 0))
}

fn decode_sort_key_state(d: &mut Decoder<'_>) -> Result<SortKeyState, SnapError> {
    Ok(SortKeyState {
        dst: d.read_u16()?,
        target: decode_mut_slice_target(d)?,
        closure: decode_value(d, 0)?,
        items_hid: HeapId(d.read_u32()?),
        len: d.read_usize_u64()?,
        next_idx: d.read_usize_u64()?,
        keys: d.read_vec(|d| decode_value(d, 0))?,
    })
}

fn encode_return_target(e: &mut Encoder, rt: &ReturnTarget) -> Result<(), SnapError> {
    match rt {
        ReturnTarget::TopLevel => e.u8(0),
        ReturnTarget::WriteReg { dst } => {
            e.u8(1);
            e.u16(*dst);
        }
        ReturnTarget::WriteConst { const_idx, dst } => {
            e.u8(2);
            e.u32(*const_idx);
            e.u16(*dst);
        }
        ReturnTarget::IterAdvance { iter_id } => {
            e.u8(3);
            e.u32(iter_id.0);
        }
        ReturnTarget::SortByCmp => e.u8(4),
        ReturnTarget::SortByKeyEval => e.u8(5),
        ReturnTarget::MapEntryAndModify { dst, self_val } => {
            e.u8(6);
            e.u16(*dst);
            encode_value(e, self_val, 0)?;
        }
        ReturnTarget::MapEntryOrInsert {
            dst,
            map_hid,
            key_val,
            key,
            is_btree,
        } => {
            e.u8(7);
            e.u16(*dst);
            e.u32(map_hid.0);
            encode_value(e, key_val, 0)?;
            encode_value_key(e, key, 0)?;
            e.bool(*is_btree);
        }
        ReturnTarget::FmtAdvance => {
            e.require_v3()?;
            e.u8(8);
        }
        ReturnTarget::JoinSlot {
            join_frame_idx,
            slot_idx,
        } => {
            e.require_v3()?;
            e.u8(9);
            e.usize_u64(*join_frame_idx);
            e.usize_u64(*slot_idx);
        }
    }
    Ok(())
}

fn decode_return_target(d: &mut Decoder<'_>) -> Result<ReturnTarget, SnapError> {
    match d.read_u8()? {
        0 => Ok(ReturnTarget::TopLevel),
        1 => Ok(ReturnTarget::WriteReg { dst: d.read_u16()? }),
        2 => Ok(ReturnTarget::WriteConst {
            const_idx: d.read_u32()?,
            dst: d.read_u16()?,
        }),
        3 => Ok(ReturnTarget::IterAdvance {
            iter_id: HeapId(d.read_u32()?),
        }),
        4 => Ok(ReturnTarget::SortByCmp),
        5 => Ok(ReturnTarget::SortByKeyEval),
        6 => Ok(ReturnTarget::MapEntryAndModify {
            dst: d.read_u16()?,
            self_val: decode_value(d, 0)?,
        }),
        7 => Ok(ReturnTarget::MapEntryOrInsert {
            dst: d.read_u16()?,
            map_hid: HeapId(d.read_u32()?),
            key_val: decode_value(d, 0)?,
            key: decode_value_key(d, 0)?,
            is_btree: d.read_bool()?,
        }),
        8 => {
            d.require_v3()?;
            Ok(ReturnTarget::FmtAdvance)
        }
        9 => {
            d.require_v3()?;
            Ok(ReturnTarget::JoinSlot {
                join_frame_idx: d.read_usize_u64()?,
                slot_idx: d.read_usize_u64()?,
            })
        }
        tag => Err(SnapError::InvalidTag {
            kind: "ReturnTarget",
            tag,
        }),
    }
}

fn encode_fmt_state(e: &mut Encoder, st: &FmtState) -> Result<(), SnapError> {
    e.str(&st.buf)?;
    e.opt(&st.width, |e, w| {
        e.usize_u64(*w);
        Ok(())
    })?;
    e.opt(&st.precision, |e, p| {
        e.usize_u64(*p);
        Ok(())
    })?;
    e.char(st.fill);
    e.opt(&st.align, |e, a| {
        e.u8(*a);
        Ok(())
    })?;
    e.bool(st.alternate);
    e.bool(st.sign_plus);
    e.bool(st.sign_zero);
    Ok(())
}

fn decode_fmt_state(d: &mut Decoder<'_>) -> Result<FmtState, SnapError> {
    Ok(FmtState {
        buf: d.read_string()?,
        width: d.read_opt(Decoder::read_usize_u64)?,
        precision: d.read_opt(Decoder::read_usize_u64)?,
        fill: d.read_char()?,
        align: d.read_opt(Decoder::read_u8)?,
        alternate: d.read_bool()?,
        sign_plus: d.read_bool()?,
        sign_zero: d.read_bool()?,
    })
}

fn encode_debug_builder_state(e: &mut Encoder, st: &DebugBuilderState) -> Result<(), SnapError> {
    e.u8(match st.kind {
        DebugBuilderKind::Struct => 0,
        DebugBuilderKind::Tuple => 1,
        DebugBuilderKind::List => 2,
        DebugBuilderKind::Set => 3,
        DebugBuilderKind::Map => 4,
    });
    e.u32(st.fmt_hid.0);
    e.str(&st.name)?;
    e.vec(&st.entries, |e, (k, v)| {
        e.opt(k, |e, ks| e.str(ks))?;
        e.str(v)
    })?;
    e.opt(&st.pending_key, |e, ks| e.str(ks))?;
    e.bool(st.non_exhaustive);
    e.bool(st.alternate);
    Ok(())
}

fn decode_debug_builder_state(d: &mut Decoder<'_>) -> Result<DebugBuilderState, SnapError> {
    let kind = match d.read_u8()? {
        0 => DebugBuilderKind::Struct,
        1 => DebugBuilderKind::Tuple,
        2 => DebugBuilderKind::List,
        3 => DebugBuilderKind::Set,
        4 => DebugBuilderKind::Map,
        tag => {
            return Err(SnapError::InvalidTag {
                kind: "DebugBuilderKind",
                tag,
            });
        }
    };
    let fmt_hid = HeapId(d.read_u32()?);
    let name = d.read_string()?;
    let entries = d.read_vec(|d| Ok((d.read_opt(Decoder::read_string)?, d.read_string()?)))?;
    let pending_key = d.read_opt(Decoder::read_string)?;
    let non_exhaustive = d.read_bool()?;
    let alternate = d.read_bool()?;
    Ok(DebugBuilderState {
        kind,
        fmt_hid,
        name,
        entries,
        pending_key,
        non_exhaustive,
        alternate,
    })
}

fn encode_format_mode(e: &mut Encoder, mode: FormatMode) {
    e.u8(match mode {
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
    });
}

fn decode_format_mode(d: &mut Decoder<'_>) -> Result<FormatMode, SnapError> {
    Ok(match d.read_u8()? {
        0 => FormatMode::Display,
        1 => FormatMode::Debug,
        2 => FormatMode::DebugPretty,
        3 => FormatMode::LowerHex,
        4 => FormatMode::UpperHex,
        5 => FormatMode::Binary,
        6 => FormatMode::Octal,
        7 => FormatMode::LowerExp,
        8 => FormatMode::UpperExp,
        9 => FormatMode::Pointer,
        tag => {
            return Err(SnapError::InvalidTag {
                kind: "FormatMode",
                tag,
            });
        }
    })
}

fn encode_format_spec(e: &mut Encoder, spec: &FormatSpec) -> Result<(), SnapError> {
    encode_format_mode(e, spec.mode);
    e.str(&spec.raw_spec)
}

fn decode_format_spec(d: &mut Decoder<'_>) -> Result<FormatSpec, SnapError> {
    Ok(FormatSpec {
        mode: decode_format_mode(d)?,
        raw_spec: d.read_string()?,
    })
}

fn encode_format_segment(e: &mut Encoder, seg: &FormatSegment) -> Result<(), SnapError> {
    match seg {
        FormatSegment::Literal(s) => {
            e.u8(0);
            e.str(s)
        }
        FormatSegment::Placeholder { arg_index, spec } => {
            e.u8(1);
            e.usize_u64(*arg_index);
            encode_format_spec(e, spec)
        }
    }
}

fn decode_format_segment(d: &mut Decoder<'_>) -> Result<FormatSegment, SnapError> {
    match d.read_u8()? {
        0 => Ok(FormatSegment::Literal(d.read_string()?)),
        1 => Ok(FormatSegment::Placeholder {
            arg_index: d.read_usize_u64()?,
            spec: decode_format_spec(d)?,
        }),
        tag => Err(SnapError::InvalidTag {
            kind: "FormatSegment",
            tag,
        }),
    }
}

fn encode_format_finish_target(e: &mut Encoder, ft: &FormatFinishTarget) -> Result<(), SnapError> {
    match ft {
        FormatFinishTarget::WriteStringReg { dst } => {
            e.u8(0);
            e.u16(*dst);
        }
        FormatFinishTarget::WriteBuilderRef { ret_ref, dst } => {
            e.u8(1);
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
        FormatFinishTarget::DebugStructField {
            builder_hid,
            field_name,
            ret_ref,
            dst,
        } => {
            e.u8(2);
            e.u32(builder_hid.0);
            e.str(field_name)?;
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
        FormatFinishTarget::DebugTupleField {
            builder_hid,
            ret_ref,
            dst,
        } => {
            e.u8(3);
            e.u32(builder_hid.0);
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
        FormatFinishTarget::DebugListOrSetEntry {
            builder_hid,
            ret_ref,
            dst,
        } => {
            e.u8(4);
            e.u32(builder_hid.0);
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
        FormatFinishTarget::DebugMapKey {
            builder_hid,
            ret_ref,
            dst,
        } => {
            e.u8(5);
            e.u32(builder_hid.0);
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
        FormatFinishTarget::DebugMapValue {
            builder_hid,
            ret_ref,
            dst,
        } => {
            e.u8(6);
            e.u32(builder_hid.0);
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
        FormatFinishTarget::DebugMapEntry {
            builder_hid,
            key_str,
            val_v,
            alternate,
            ret_ref,
            dst,
        } => {
            e.u8(7);
            e.u32(builder_hid.0);
            e.opt(key_str, |e, s| e.str(s))?;
            encode_value(e, val_v, 0)?;
            e.bool(*alternate);
            encode_value(e, ret_ref, 0)?;
            e.u16(*dst);
        }
    }
    Ok(())
}

fn decode_format_finish_target(d: &mut Decoder<'_>) -> Result<FormatFinishTarget, SnapError> {
    match d.read_u8()? {
        0 => Ok(FormatFinishTarget::WriteStringReg { dst: d.read_u16()? }),
        1 => Ok(FormatFinishTarget::WriteBuilderRef {
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        2 => Ok(FormatFinishTarget::DebugStructField {
            builder_hid: HeapId(d.read_u32()?),
            field_name: d.read_string()?,
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        3 => Ok(FormatFinishTarget::DebugTupleField {
            builder_hid: HeapId(d.read_u32()?),
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        4 => Ok(FormatFinishTarget::DebugListOrSetEntry {
            builder_hid: HeapId(d.read_u32()?),
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        5 => Ok(FormatFinishTarget::DebugMapKey {
            builder_hid: HeapId(d.read_u32()?),
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        6 => Ok(FormatFinishTarget::DebugMapValue {
            builder_hid: HeapId(d.read_u32()?),
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        7 => Ok(FormatFinishTarget::DebugMapEntry {
            builder_hid: HeapId(d.read_u32()?),
            key_str: d.read_opt(Decoder::read_string)?,
            val_v: decode_value(d, 0)?,
            alternate: d.read_bool()?,
            ret_ref: decode_value(d, 0)?,
            dst: d.read_u16()?,
        }),
        tag => Err(SnapError::InvalidTag {
            kind: "FormatFinishTarget",
            tag,
        }),
    }
}

fn encode_fmt_container_kind(e: &mut Encoder, k: &FmtContainerKind) -> Result<(), SnapError> {
    match k {
        FmtContainerKind::Tuple => e.u8(0),
        FmtContainerKind::List => e.u8(1),
        FmtContainerKind::Set => e.u8(2),
        FmtContainerKind::Map => e.u8(3),
        FmtContainerKind::Struct { name, field_names } => {
            e.u8(4);
            e.str(name)?;
            e.vec(field_names, |e, s| e.str(s))?;
        }
        FmtContainerKind::TupleStruct { name } => {
            e.u8(5);
            e.str(name)?;
        }
        FmtContainerKind::OptionSome => e.u8(6),
        FmtContainerKind::ResultVariant(b) => {
            e.u8(7);
            e.bool(*b);
        }
    }
    Ok(())
}

fn decode_fmt_container_kind(d: &mut Decoder<'_>) -> Result<FmtContainerKind, SnapError> {
    match d.read_u8()? {
        0 => Ok(FmtContainerKind::Tuple),
        1 => Ok(FmtContainerKind::List),
        2 => Ok(FmtContainerKind::Set),
        3 => Ok(FmtContainerKind::Map),
        4 => Ok(FmtContainerKind::Struct {
            name: d.read_string()?,
            field_names: d.read_vec(Decoder::read_string)?,
        }),
        5 => Ok(FmtContainerKind::TupleStruct {
            name: d.read_string()?,
        }),
        6 => Ok(FmtContainerKind::OptionSome),
        7 => Ok(FmtContainerKind::ResultVariant(d.read_bool()?)),
        tag => Err(SnapError::InvalidTag {
            kind: "FmtContainerKind",
            tag,
        }),
    }
}

fn encode_fmt_frame(e: &mut Encoder, frame: &FmtFrame) -> Result<(), SnapError> {
    match frame {
        FmtFrame::Template {
            segments,
            args,
            seg_idx,
            waiting_child,
            buf,
        } => {
            e.u8(0);
            e.vec(segments, encode_format_segment)?;
            e.vec(args, |e, (v, spec)| {
                encode_value(e, v, 0)?;
                encode_format_spec(e, spec)
            })?;
            e.usize_u64(*seg_idx);
            e.bool(*waiting_child);
            e.str(buf)?;
        }
        FmtFrame::Value {
            val,
            spec,
            apply_outer_pad,
            phase,
        } => {
            e.u8(1);
            encode_value(e, val, 0)?;
            encode_format_spec(e, spec)?;
            e.bool(*apply_outer_pad);
            match phase {
                FmtValuePhase::Start => e.u8(0),
                FmtValuePhase::WaitUserFmt { fmt_hid } => {
                    e.u8(1);
                    e.u32(fmt_hid.0);
                }
                FmtValuePhase::WaitChild => e.u8(2),
            }
        }
        FmtFrame::Container {
            kind,
            items,
            next_idx,
            rendered,
            alternate,
        } => {
            e.u8(2);
            encode_fmt_container_kind(e, kind)?;
            e.vec(items, |e, v| encode_value(e, v, 0))?;
            e.usize_u64(*next_idx);
            e.vec(rendered, |e, s| e.str(s))?;
            e.bool(*alternate);
        }
        FmtFrame::DebugEntries {
            builder_hid,
            iter_hid,
            is_map,
            alternate,
            step,
            pending_key,
            pending_val,
        } => {
            e.u8(3);
            e.u32(builder_hid.0);
            e.u32(iter_hid.0);
            e.bool(*is_map);
            e.bool(*alternate);
            e.u8(*step);
            e.opt(pending_key, |e, s| e.str(s))?;
            e.opt(pending_val, |e, v| encode_value(e, v, 0))?;
        }
    }
    Ok(())
}

fn decode_fmt_frame(d: &mut Decoder<'_>) -> Result<FmtFrame, SnapError> {
    match d.read_u8()? {
        0 => Ok(FmtFrame::Template {
            segments: d.read_vec(decode_format_segment)?,
            args: d.read_vec(|d| Ok((decode_value(d, 0)?, decode_format_spec(d)?)))?,
            seg_idx: d.read_usize_u64()?,
            waiting_child: d.read_bool()?,
            buf: d.read_string()?,
        }),
        1 => {
            let val = decode_value(d, 0)?;
            let spec = decode_format_spec(d)?;
            let apply_outer_pad = d.read_bool()?;
            let phase = match d.read_u8()? {
                0 => FmtValuePhase::Start,
                1 => FmtValuePhase::WaitUserFmt {
                    fmt_hid: HeapId(d.read_u32()?),
                },
                2 => FmtValuePhase::WaitChild,
                tag => {
                    return Err(SnapError::InvalidTag {
                        kind: "FmtValuePhase",
                        tag,
                    });
                }
            };
            Ok(FmtFrame::Value {
                val,
                spec,
                apply_outer_pad,
                phase,
            })
        }
        2 => Ok(FmtFrame::Container {
            kind: decode_fmt_container_kind(d)?,
            items: d.read_vec(|d| decode_value(d, 0))?,
            next_idx: d.read_usize_u64()?,
            rendered: d.read_vec(Decoder::read_string)?,
            alternate: d.read_bool()?,
        }),
        3 => Ok(FmtFrame::DebugEntries {
            builder_hid: HeapId(d.read_u32()?),
            iter_hid: HeapId(d.read_u32()?),
            is_map: d.read_bool()?,
            alternate: d.read_bool()?,
            step: d.read_u8()?,
            pending_key: d.read_opt(Decoder::read_string)?,
            pending_val: d.read_opt(|d| decode_value(d, 0))?,
        }),
        tag => Err(SnapError::InvalidTag {
            kind: "FmtFrame",
            tag,
        }),
    }
}

fn encode_format_eval_state(e: &mut Encoder, state: &FormatEvalState) -> Result<(), SnapError> {
    e.require_v3()?;
    encode_format_finish_target(e, &state.finish)?;
    e.vec(&state.stack, encode_fmt_frame)?;
    e.opt(&state.last_str, |e, s| e.str(s))?;
    e.opt(&state.pending_user_ret, |e, v| encode_value(e, v, 0))?;
    e.opt(&state.pending_iter_item, |e, inner| {
        e.opt(inner, |e, v| encode_value(e, v, 0))
    })
}

fn decode_format_eval_state(d: &mut Decoder<'_>) -> Result<FormatEvalState, SnapError> {
    d.require_v3()?;
    Ok(FormatEvalState {
        finish: decode_format_finish_target(d)?,
        stack: d.read_vec(decode_fmt_frame)?,
        last_str: d.read_opt(Decoder::read_string)?,
        pending_user_ret: d.read_opt(|d| decode_value(d, 0))?,
        pending_iter_item: d.read_opt(|d| d.read_opt(|d| decode_value(d, 0)))?,
    })
}

fn encode_join_eval_state(e: &mut Encoder, j: &JoinEvalState) -> Result<(), SnapError> {
    e.u16(j.dst);
    e.bool(j.is_any);
    e.vec(&j.slots, |e, h| {
        e.u32(h.0);
        Ok(())
    })?;
    e.vec(&j.results, |e, opt| e.opt(opt, |e, v| encode_value(e, v, 0)))?;
    e.usize_u64(j.cursor);
    Ok(())
}

fn decode_join_eval_state(d: &mut Decoder<'_>) -> Result<JoinEvalState, SnapError> {
    Ok(JoinEvalState {
        dst: d.read_u16()?,
        is_any: d.read_bool()?,
        slots: d.read_vec(|d| Ok(HeapId(d.read_u32()?)))?,
        results: d.read_vec(|d| d.read_opt(|d| decode_value(d, 0)))?,
        cursor: d.read_usize_u64()?,
    })
}

fn encode_call_frame(e: &mut Encoder, f: &CallFrame) -> Result<(), SnapError> {
    encode_call_frame_depth(e, f, 0)
}

fn encode_call_frame_depth(
    e: &mut Encoder,
    f: &CallFrame,
    depth: usize,
) -> Result<(), SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    e.u32(f.fn_idx);
    e.usize_u64(f.pc);
    e.vec(&f.regs, |e, v| encode_value(e, v, 0))?;
    e.vec(&f.capture_aliases, |e, op| {
        e.opt(op, |e, p| encode_place(e, p, 0))
    })?;
    encode_return_target(e, &f.return_target)?;
    e.u64(f.fn_fuel);
    e.opt(&f.active_iter, encode_iter_eval_state)?;
    e.opt(&f.active_sort_by, encode_sort_by_state)?;
    e.opt(&f.active_sort_key, encode_sort_key_state)?;
    if e.version >= VERSION_V3 {
        e.opt(&f.active_fmt, encode_format_eval_state)?;
        e.opt(&f.active_join, encode_join_eval_state)?;
    } else if f.active_fmt.is_some() || f.active_join.is_some() {
        return Err(SnapError::UnsupportedVersion(e.version));
    }
    Ok(())
}

fn decode_call_frame(d: &mut Decoder<'_>) -> Result<CallFrame, SnapError> {
    decode_call_frame_depth(d, 0)
}

fn decode_call_frame_depth(d: &mut Decoder<'_>, depth: usize) -> Result<CallFrame, SnapError> {
    if depth > MAX_DEPTH {
        return Err(SnapError::DepthLimitExceeded);
    }
    let fn_idx = d.read_u32()?;
    let pc = d.read_usize_u64()?;
    let regs = d.read_vec(|d| decode_value(d, 0))?;
    let capture_aliases = d.read_vec(|d| d.read_opt(|d| decode_place(d, 0)))?;
    let return_target = decode_return_target(d)?;
    let fn_fuel = d.read_u64()?;
    let active_iter = d.read_opt(decode_iter_eval_state)?;
    let active_sort_by = d.read_opt(decode_sort_by_state)?;
    let active_sort_key = d.read_opt(decode_sort_key_state)?;
    let (active_fmt, active_join) = if d.version >= VERSION_V3 {
        (
            d.read_opt(decode_format_eval_state)?,
            d.read_opt(decode_join_eval_state)?,
        )
    } else {
        (None, None)
    };
    Ok(CallFrame {
        fn_idx,
        pc,
        regs,
        capture_aliases,
        return_target,
        fn_fuel,
        active_iter,
        active_fmt,
        active_sort_by,
        active_sort_key,
        active_join,
    })
}

pub(crate) fn decode_v1_for_migration(
    v1_bytes: &[u8],
    fn_count: usize,
) -> Result<VmSnapshotData, SnapError> {
    if fn_count > MAX_VEC_ELEMS {
        return Err(SnapError::LimitExceeded(format!(
            "fn_count {fn_count} exceeds maximum {MAX_VEC_ELEMS}"
        )));
    }
    let (version, payload) = verify_and_split_payload(v1_bytes)?;
    if version != VERSION_V1 {
        return Err(SnapError::UnsupportedVersion(version));
    }
    decode_payload(VERSION_V1, payload, fn_count)
}

pub(crate) fn decode_v2_for_migration(v2_bytes: &[u8]) -> Result<VmSnapshotData, SnapError> {
    let (version, payload) = verify_and_split_payload(v2_bytes)?;
    if version != VERSION_V2 {
        return Err(SnapError::UnsupportedVersion(version));
    }
    decode_payload(VERSION_V2, payload, 0)
}
