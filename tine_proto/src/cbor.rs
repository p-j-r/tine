//! Pure safe-Rust RFC 8949 §4.2 deterministic/canonical CBOR codec for `serde_json::Value`.
//!
//! Enforces:
//! - Shortest-length unsigned (major 0: `0..=u64::MAX`) and negative (major 1: clamped to
//!   `i64::MIN`, rejecting `-2^64 ..< -2^63`) integers, rejecting overlong encodings.
//! - Shortest IEEE 754 floats (`f16` / `f32` / `f64`), rejecting NaN/Infinity.
//! - Booleans (`0xf4` / `0xf5`), `null` (`0xf6`), UTF-8 text strings (major 3), definite-length
//!   arrays (major 4), and definite-length maps (major 5).
//! - Incoming definite-length byte strings (major 2) decode to arrays of `u8` integers;
//!   outbound byte arrays encode as definite-length CBOR arrays (major 4).
//! - Map keys MUST be UTF-8 text strings (major 3) at every nesting depth; duplicate map keys
//!   are rejected on decode, and outbound map keys use RFC 8949 §4.2.1 length-first ordering.
//! - Iterative pre-scan (`check_cbor_depth`) enforces container depth, canonical integer/length
//!   headers, and rejects semantic tags (major 6), indefinite-length items (`ai = 31` / `0xff`),
//!   unsupported simple values, and trailing bytes before allocating containers.

use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::frame::FrameError;

/// Cap on initial container vector/map preallocation to prevent malformed-length OOMs.
const MAX_PREALLOC: usize = 4_096;
/// Step limit for best-effort header ID skipping on malformed/deep CBOR packets.
const MAX_BEST_EFFORT_SKIP_STEPS: usize = 65_536;

enum EncodeStep<'a> {
    Value(&'a JsonValue),
    TextKey(&'a str),
}

/// Encodes a [`JsonValue`] into canonical RFC 8949 §4.2 CBOR bytes.
pub fn encode_cbor(val: &JsonValue) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(64);
    let mut stack = Vec::with_capacity(16);
    stack.push(EncodeStep::Value(val));

    while let Some(step) = stack.pop() {
        match step {
            EncodeStep::TextKey(k) => encode_text(k, &mut out),
            EncodeStep::Value(v) => match v {
                JsonValue::Null => out.push(0xf6),
                JsonValue::Bool(false) => out.push(0xf4),
                JsonValue::Bool(true) => out.push(0xf5),
                JsonValue::Number(n) => encode_number(n, &mut out)?,
                JsonValue::String(s) => encode_text(s, &mut out),
                JsonValue::Array(arr) => {
                    write_major_arg(4, arr.len() as u64, &mut out);
                    for elem in arr.iter().rev() {
                        stack.push(EncodeStep::Value(elem));
                    }
                }
                JsonValue::Object(map) => {
                    write_major_arg(5, map.len() as u64, &mut out);
                    if !map.is_empty() {
                        // RFC 8949 §4.2.1: sort map keys by encoded bytewise lexicographic order
                        // (identical to length-first `(len, bytes)` for canonical Major 3 UTF-8 strings).
                        let mut entries: Vec<(&str, &JsonValue)> =
                            map.iter().map(|(k, val)| (k.as_str(), val)).collect();
                        entries.sort_unstable_by(|(ka, _), (kb, _)| {
                            (ka.len(), ka.as_bytes()).cmp(&(kb.len(), kb.as_bytes()))
                        });
                        for (k, val) in entries.into_iter().rev() {
                            stack.push(EncodeStep::Value(val));
                            stack.push(EncodeStep::TextKey(k));
                        }
                    }
                }
            },
        }
    }

    Ok(out)
}

#[inline]
fn write_major_arg(major: u8, arg: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if arg <= 23 {
        out.push(prefix | (arg as u8));
    } else if arg <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(arg as u8);
    } else if arg <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

#[inline]
fn encode_text(s: &str, out: &mut Vec<u8>) {
    write_major_arg(3, s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn encode_number(n: &JsonNumber, out: &mut Vec<u8>) -> Result<(), FrameError> {
    if let Some(u) = n.as_u64() {
        write_major_arg(0, u, out);
        return Ok(());
    }
    if let Some(i) = n.as_i64() {
        // Negative integer in CBOR Major 1 encodes `-1 - arg` (`arg = !i as u64`).
        write_major_arg(1, (!i) as u64, out);
        return Ok(());
    }
    if let Some(f) = n.as_f64() {
        if !f.is_finite() {
            return Err(FrameError::InvalidCbor(
                "non-finite float cannot be encoded in CBOR".into(),
            ));
        }
        if let Some(h) = f64_to_f16_exact(f) {
            out.push(0xf9);
            out.extend_from_slice(&h.to_be_bytes());
            return Ok(());
        }
        let f32_val = f as f32;
        if f64::from(f32_val).to_bits() == f.to_bits() {
            out.push(0xfa);
            out.extend_from_slice(&f32_val.to_be_bytes());
            return Ok(());
        }
        out.push(0xfb);
        out.extend_from_slice(&f.to_be_bytes());
        return Ok(());
    }
    Err(FrameError::InvalidCbor("unsupported JSON number".into()))
}

/// Converts a finite `f64` to an IEEE 754 binary16 bit pattern if and only if
/// converting back to `f64` preserves the exact bit representation (including `-0.0`).
#[inline]
pub(crate) fn f64_to_f16_exact(f: f64) -> Option<u16> {
    if !f.is_finite() {
        return None;
    }
    let bits = f.to_bits();
    let sign = ((bits >> 48) & 0x8000) as u16;
    let abs_bits = bits & 0x7fff_ffff_ffff_ffff;
    if abs_bits == 0 {
        return Some(sign);
    }
    let exp = ((abs_bits >> 52) as i32) - 1023;
    let frac = abs_bits & 0x000f_ffff_ffff_ffff;
    if (-14..=15).contains(&exp) {
        // Normal binary16: requires lower 42 mantissa bits to be zero.
        if (frac & ((1u64 << 42) - 1)) != 0 {
            return None;
        }
        let h_exp = ((exp + 15) as u16) << 10;
        let h_frac = (frac >> 42) as u16;
        return Some(sign | h_exp | h_frac);
    }
    if (-24..=-15).contains(&exp) {
        // Subnormal binary16: value = (-1)^s * frac_16 * 2^-24.
        let shift = (-14 - exp) as u32;
        let full_sig = (1u64 << 52) | frac;
        let low_bits = 42 + shift;
        if (full_sig & ((1u64 << low_bits) - 1)) != 0 {
            return None;
        }
        let h_frac = (full_sig >> low_bits) as u16;
        return Some(sign | h_frac);
    }
    None
}

/// Decodes an IEEE 754 binary16 bit pattern into an `f64`.
#[inline]
pub(crate) fn f16_to_f64(bits: u16) -> f64 {
    let sign = (u64::from(bits & 0x8000)) << 48;
    let exp = (bits >> 10) & 0x1f;
    let frac = u64::from(bits & 0x03ff);
    if exp == 0 {
        if frac == 0 {
            return f64::from_bits(sign);
        }
        // Subnormal: frac * 2^-24 (exact multiplication by 2^-24 in IEEE 754 binary64).
        let two_pow_neg24 = f64::from_bits(0x3e70_0000_0000_0000);
        let mag = (frac as f64) * two_pow_neg24;
        return if sign != 0 { -mag } else { mag };
    }
    if exp == 31 {
        if frac == 0 {
            return f64::from_bits(sign | 0x7ff0_0000_0000_0000);
        }
        return f64::from_bits(sign | 0x7ff8_0000_0000_0000 | (frac << 42));
    }
    let f64_exp = (u64::from(exp) + (1023 - 15)) << 52;
    let f64_frac = frac << 42;
    f64::from_bits(sign | f64_exp | f64_frac)
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    #[inline]
    fn remaining(&self) -> usize {
        self.bytes.len() - self.pos
    }

    fn read_u8(&mut self) -> Result<u8, FrameError> {
        if self.pos >= self.bytes.len() {
            return Err(FrameError::InvalidCbor("truncated CBOR input".into()));
        }
        let b = self.bytes[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16, FrameError> {
        let s = self.read_slice(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn read_u32_be(&mut self) -> Result<u32, FrameError> {
        let s = self.read_slice(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, FrameError> {
        let s = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FrameError::InvalidCbor("CBOR length overflow".into()))?;
        if end > self.bytes.len() {
            return Err(FrameError::InvalidCbor(format!(
                "truncated CBOR input: need {len} bytes, {} remaining",
                self.remaining()
            )));
        }
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }
}

#[inline]
fn read_canonical_uint(cursor: &mut Cursor<'_>, ai: u8) -> Result<u64, FrameError> {
    match ai {
        0..=23 => Ok(u64::from(ai)),
        24 => {
            let v = cursor.read_u8()?;
            if v < 24 {
                return Err(FrameError::InvalidCbor(format!(
                    "non-canonical 1-byte CBOR integer {v}"
                )));
            }
            Ok(u64::from(v))
        }
        25 => {
            let v = cursor.read_u16_be()?;
            if v <= u16::from(u8::MAX) {
                return Err(FrameError::InvalidCbor(format!(
                    "non-canonical 2-byte CBOR integer {v}"
                )));
            }
            Ok(u64::from(v))
        }
        26 => {
            let v = cursor.read_u32_be()?;
            if v <= u32::from(u16::MAX) {
                return Err(FrameError::InvalidCbor(format!(
                    "non-canonical 4-byte CBOR integer {v}"
                )));
            }
            Ok(u64::from(v))
        }
        27 => {
            let v = cursor.read_u64_be()?;
            if v <= u64::from(u32::MAX) {
                return Err(FrameError::InvalidCbor(format!(
                    "non-canonical 8-byte CBOR integer {v}"
                )));
            }
            Ok(v)
        }
        31 => Err(FrameError::InvalidCbor(
            "indefinite-length CBOR item is forbidden".into(),
        )),
        other => Err(FrameError::InvalidCbor(format!(
            "reserved CBOR additional info {other}"
        ))),
    }
}

/// Iteratively pre-scans CBOR container nesting depth, canonical integer headers,
/// definite-length bounds, and trailing bytes without allocating decoded [`JsonValue`] trees.
pub fn check_cbor_depth(bytes: &[u8], max_depth: usize) -> Result<(), FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::InvalidCbor("empty CBOR buffer".into()));
    }
    let mut cursor = Cursor::new(bytes);
    let mut stack: Vec<usize> = Vec::with_capacity(16);
    let mut read_root = false;

    loop {
        while stack.last() == Some(&0) {
            stack.pop();
        }
        if stack.is_empty() {
            if read_root {
                break;
            }
            read_root = true;
        } else if let Some(rem) = stack.last_mut() {
            *rem -= 1;
        }

        let ib = cursor.read_u8()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;

        match major {
            0 | 1 => {
                let _ = read_canonical_uint(&mut cursor, ai)?;
            }
            2 | 3 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let len = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR length overflow".into()))?;
                let _ = cursor.read_slice(len)?;
            }
            4 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let next_depth = stack.len().saturating_add(1);
                if next_depth > max_depth {
                    return Err(FrameError::JsonNestingExceeded {
                        depth: next_depth,
                        max: max_depth,
                    });
                }
                let len = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR array length overflow".into()))?;
                if len > cursor.remaining() {
                    return Err(FrameError::InvalidCbor(format!(
                        "CBOR array length {len} exceeds remaining {} bytes",
                        cursor.remaining()
                    )));
                }
                if len > 0 {
                    stack.push(len);
                }
            }
            5 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let next_depth = stack.len().saturating_add(1);
                if next_depth > max_depth {
                    return Err(FrameError::JsonNestingExceeded {
                        depth: next_depth,
                        max: max_depth,
                    });
                }
                let pairs = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR map length overflow".into()))?;
                let items = pairs
                    .checked_mul(2)
                    .ok_or_else(|| FrameError::InvalidCbor("CBOR map item count overflow".into()))?;
                if items > cursor.remaining() {
                    return Err(FrameError::InvalidCbor(format!(
                        "CBOR map arity {pairs} exceeds remaining {} bytes",
                        cursor.remaining()
                    )));
                }
                if items > 0 {
                    stack.push(items);
                }
            }
            6 => {
                return Err(FrameError::InvalidCbor(
                    "CBOR semantic tags (major type 6) are unsupported".into(),
                ));
            }
            7 => match ai {
                20..=22 => {}
                25 => {
                    let _ = cursor.read_u16_be()?;
                }
                26 => {
                    let _ = cursor.read_u32_be()?;
                }
                27 => {
                    let _ = cursor.read_u64_be()?;
                }
                31 => {
                    return Err(FrameError::InvalidCbor(
                        "indefinite-length CBOR break (0xff) is forbidden".into(),
                    ));
                }
                other => {
                    return Err(FrameError::InvalidCbor(format!(
                        "unsupported CBOR simple value or additional info {other}"
                    )));
                }
            },
            _ => unreachable!(),
        }
    }

    if cursor.remaining() != 0 {
        return Err(FrameError::InvalidCbor(format!(
            "trailing {} bytes after CBOR item",
            cursor.remaining()
        )));
    }

    Ok(())
}

enum ActiveContainer {
    Array {
        items: Vec<JsonValue>,
        remaining: usize,
    },
    Map {
        map: JsonMap<String, JsonValue>,
        remaining: usize,
        current_key: Option<String>,
    },
}

/// Decodes a canonical/deterministic CBOR byte slice into a [`JsonValue`],
/// running [`check_cbor_depth`] before allocating containers and rejecting duplicate keys,
/// non-string map keys, non-canonical integers, indefinite-length items, and non-finite floats.
pub fn decode_cbor(bytes: &[u8], max_depth: usize) -> Result<JsonValue, FrameError> {
    check_cbor_depth(bytes, max_depth)?;

    let mut cursor = Cursor::new(bytes);
    let mut stack: Vec<ActiveContainer> = Vec::new();
    let mut root: Option<JsonValue> = None;

    loop {
        let should_read_item = match stack.last_mut() {
            None => {
                if root.is_some() {
                    break;
                }
                true
            }
            Some(ActiveContainer::Array { items, remaining }) => {
                if *remaining == 0 {
                    let items = std::mem::take(items);
                    stack.pop();
                    deliver_value(JsonValue::Array(items), &mut stack, &mut root);
                    false
                } else {
                    *remaining -= 1;
                    true
                }
            }
            Some(ActiveContainer::Map {
                map,
                remaining,
                current_key,
            }) => {
                if current_key.is_none() {
                    if *remaining == 0 {
                        let map = std::mem::take(map);
                        stack.pop();
                        deliver_value(JsonValue::Object(map), &mut stack, &mut root);
                        false
                    } else {
                        *remaining -= 1;
                        let key = read_map_key(&mut cursor)?;
                        if map.contains_key(&key) {
                            return Err(FrameError::InvalidCbor(format!(
                                "duplicate CBOR map key `{key}`"
                            )));
                        }
                        *current_key = Some(key);
                        true
                    }
                } else {
                    true
                }
            }
        };

        if !should_read_item {
            continue;
        }

        let ib = cursor.read_u8()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;

        match major {
            0 => {
                let u = read_canonical_uint(&mut cursor, ai)?;
                deliver_value(JsonValue::Number(u.into()), &mut stack, &mut root);
            }
            1 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let signed = -1i128 - i128::from(arg);
                let i = i64::try_from(signed).map_err(|_| {
                    FrameError::InvalidCbor("CBOR negative integer below i64::MIN".into())
                })?;
                deliver_value(JsonValue::Number(i.into()), &mut stack, &mut root);
            }
            2 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let len = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR byte string length overflow".into()))?;
                let raw = cursor.read_slice(len)?;
                let mut arr = Vec::with_capacity(raw.len().min(MAX_PREALLOC));
                for &b in raw {
                    arr.push(JsonValue::Number(b.into()));
                }
                deliver_value(JsonValue::Array(arr), &mut stack, &mut root);
            }
            3 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let len = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR text string length overflow".into()))?;
                let raw = cursor.read_slice(len)?;
                let s = std::str::from_utf8(raw).map_err(|e| {
                    FrameError::InvalidCbor(format!("CBOR text string is not valid UTF-8: {e}"))
                })?;
                deliver_value(JsonValue::String(s.to_owned()), &mut stack, &mut root);
            }
            4 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let len = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR array length overflow".into()))?;
                if len == 0 {
                    deliver_value(JsonValue::Array(Vec::new()), &mut stack, &mut root);
                } else {
                    stack.push(ActiveContainer::Array {
                        items: Vec::with_capacity(len.min(MAX_PREALLOC)),
                        remaining: len,
                    });
                }
            }
            5 => {
                let arg = read_canonical_uint(&mut cursor, ai)?;
                let pairs = usize::try_from(arg)
                    .map_err(|_| FrameError::InvalidCbor("CBOR map length overflow".into()))?;
                if pairs == 0 {
                    deliver_value(JsonValue::Object(JsonMap::new()), &mut stack, &mut root);
                } else {
                    stack.push(ActiveContainer::Map {
                        map: JsonMap::with_capacity(pairs.min(MAX_PREALLOC)),
                        remaining: pairs,
                        current_key: None,
                    });
                }
            }
            6 => {
                return Err(FrameError::InvalidCbor(
                    "CBOR semantic tags (major type 6) are unsupported".into(),
                ));
            }
            7 => {
                let val = match ai {
                    20 => JsonValue::Bool(false),
                    21 => JsonValue::Bool(true),
                    22 => JsonValue::Null,
                    25 => {
                        let bits = cursor.read_u16_be()?;
                        let f = f16_to_f64(bits);
                        let num = JsonNumber::from_f64(f).ok_or_else(|| {
                            FrameError::InvalidCbor(format!("non-finite f16 in CBOR: {f}"))
                        })?;
                        JsonValue::Number(num)
                    }
                    26 => {
                        let bits = cursor.read_u32_be()?;
                        let f = f64::from(f32::from_bits(bits));
                        let num = JsonNumber::from_f64(f).ok_or_else(|| {
                            FrameError::InvalidCbor(format!("non-finite f32 in CBOR: {f}"))
                        })?;
                        JsonValue::Number(num)
                    }
                    27 => {
                        let bits = cursor.read_u64_be()?;
                        let f = f64::from_bits(bits);
                        let num = JsonNumber::from_f64(f).ok_or_else(|| {
                            FrameError::InvalidCbor(format!("non-finite f64 in CBOR: {f}"))
                        })?;
                        JsonValue::Number(num)
                    }
                    other => {
                        return Err(FrameError::InvalidCbor(format!(
                            "unsupported CBOR simple value {other}"
                        )));
                    }
                };
                deliver_value(val, &mut stack, &mut root);
            }
            _ => unreachable!(),
        }
    }

    if cursor.remaining() != 0 {
        return Err(FrameError::InvalidCbor(format!(
            "trailing {} bytes after CBOR item",
            cursor.remaining()
        )));
    }

    root.ok_or_else(|| FrameError::InvalidCbor("missing root CBOR item".into()))
}

#[inline]
fn deliver_value(
    val: JsonValue,
    stack: &mut [ActiveContainer],
    root: &mut Option<JsonValue>,
) {
    match stack.last_mut() {
        None => *root = Some(val),
        Some(ActiveContainer::Array { items, .. }) => items.push(val),
        Some(ActiveContainer::Map {
            map, current_key, ..
        }) => {
            if let Some(key) = current_key.take() {
                map.insert(key, val);
            }
        }
    }
}

fn read_map_key(cursor: &mut Cursor<'_>) -> Result<String, FrameError> {
    let ib = cursor.read_u8()?;
    let major = ib >> 5;
    let ai = ib & 0x1f;
    if major != 3 {
        return Err(FrameError::InvalidCbor(format!(
            "CBOR map key must be a UTF-8 text string (major 3), got major {major}"
        )));
    }
    let arg = read_canonical_uint(cursor, ai)?;
    let len = usize::try_from(arg)
        .map_err(|_| FrameError::InvalidCbor("CBOR map key length overflow".into()))?;
    let raw = cursor.read_slice(len)?;
    std::str::from_utf8(raw)
        .map(str::to_owned)
        .map_err(|e| FrameError::InvalidCbor(format!("CBOR map key is not valid UTF-8: {e}")))
}

/// Best-effort iterative depth-1 scanner extracting top-level scalar `"id"` and
/// string `"session_id"` from malformed or depth-exceeded CBOR map headers without recursion.
pub(crate) fn extract_best_effort_cbor_ids(bytes: &[u8]) -> (Option<JsonValue>, Option<String>) {
    let mut cursor = Cursor::new(bytes);
    let Ok(ib) = cursor.read_u8() else {
        return (None, None);
    };
    if (ib >> 5) != 5 {
        return (None, None);
    }
    let Ok(arg) = read_canonical_uint(&mut cursor, ib & 0x1f) else {
        return (None, None);
    };
    let Ok(pairs) = usize::try_from(arg) else {
        return (None, None);
    };

    let mut id: Option<JsonValue> = None;
    let mut session_id: Option<String> = None;

    for _ in 0..pairs {
        let Ok(key) = read_map_key(&mut cursor) else {
            break;
        };
        if key == "session_id" && session_id.is_none() {
            if let Some(s) = try_read_cbor_text(&mut cursor) {
                session_id = Some(s);
            } else if !skip_cbor_item_iter(&mut cursor) {
                break;
            }
        } else if key == "id" && id.is_none() {
            if let Some(v) = try_read_cbor_scalar(&mut cursor) {
                id = Some(v);
            } else if !skip_cbor_item_iter(&mut cursor) {
                break;
            }
        } else if !skip_cbor_item_iter(&mut cursor) {
            break;
        }

        if id.is_some() && session_id.is_some() {
            break;
        }
    }

    (id, session_id)
}

fn try_read_cbor_text(cursor: &mut Cursor<'_>) -> Option<String> {
    let val_start = cursor.pos;
    let res = (|| {
        let ib = cursor.read_u8().ok()?;
        if (ib >> 5) != 3 {
            return None;
        }
        let arg = read_canonical_uint(cursor, ib & 0x1f).ok()?;
        let len = usize::try_from(arg).ok()?;
        let raw = cursor.read_slice(len).ok()?;
        std::str::from_utf8(raw).ok().map(str::to_owned)
    })();
    if res.is_none() {
        cursor.pos = val_start;
    }
    res
}

fn try_read_cbor_scalar(cursor: &mut Cursor<'_>) -> Option<JsonValue> {
    let val_start = cursor.pos;
    let res = (|| {
        let ib = cursor.read_u8().ok()?;
        let major = ib >> 5;
        let ai = ib & 0x1f;
        match major {
            0 => {
                let u = read_canonical_uint(cursor, ai).ok()?;
                Some(JsonValue::Number(u.into()))
            }
            1 => {
                let arg = read_canonical_uint(cursor, ai).ok()?;
                let signed = -1i128 - i128::from(arg);
                let i = i64::try_from(signed).ok()?;
                Some(JsonValue::Number(i.into()))
            }
            3 => {
                let arg = read_canonical_uint(cursor, ai).ok()?;
                let len = usize::try_from(arg).ok()?;
                let raw = cursor.read_slice(len).ok()?;
                let s = std::str::from_utf8(raw).ok()?;
                Some(JsonValue::String(s.to_owned()))
            }
            7 => match ai {
                20 => Some(JsonValue::Bool(false)),
                21 => Some(JsonValue::Bool(true)),
                22 => Some(JsonValue::Null),
                25 => {
                    let bits = cursor.read_u16_be().ok()?;
                    JsonNumber::from_f64(f16_to_f64(bits)).map(JsonValue::Number)
                }
                26 => {
                    let bits = cursor.read_u32_be().ok()?;
                    JsonNumber::from_f64(f64::from(f32::from_bits(bits))).map(JsonValue::Number)
                }
                27 => {
                    let bits = cursor.read_u64_be().ok()?;
                    JsonNumber::from_f64(f64::from_bits(bits)).map(JsonValue::Number)
                }
                _ => None,
            },
            _ => None,
        }
    })();
    if res.is_none() {
        cursor.pos = val_start;
    }
    res
}

fn skip_cbor_item_iter(cursor: &mut Cursor<'_>) -> bool {
    let mut remaining_items: usize = 1;
    let mut steps: usize = 0;

    while remaining_items > 0 {
        steps += 1;
        if steps > MAX_BEST_EFFORT_SKIP_STEPS {
            return false;
        }
        remaining_items -= 1;

        let Ok(ib) = cursor.read_u8() else {
            return false;
        };
        let major = ib >> 5;
        let ai = ib & 0x1f;
        match major {
            0 | 1 => {
                if read_canonical_uint(cursor, ai).is_err() {
                    return false;
                }
            }
            2 | 3 => {
                let Ok(arg) = read_canonical_uint(cursor, ai) else {
                    return false;
                };
                let Ok(len) = usize::try_from(arg) else {
                    return false;
                };
                if cursor.read_slice(len).is_err() {
                    return false;
                }
            }
            4 => {
                let Ok(arg) = read_canonical_uint(cursor, ai) else {
                    return false;
                };
                let Ok(len) = usize::try_from(arg) else {
                    return false;
                };
                if len > cursor.remaining() {
                    return false;
                }
                let Some(next) = remaining_items.checked_add(len) else {
                    return false;
                };
                remaining_items = next;
            }
            5 => {
                let Ok(arg) = read_canonical_uint(cursor, ai) else {
                    return false;
                };
                let Ok(pairs) = usize::try_from(arg) else {
                    return false;
                };
                let Some(items) = pairs.checked_mul(2) else {
                    return false;
                };
                if items > cursor.remaining() {
                    return false;
                }
                let Some(next) = remaining_items.checked_add(items) else {
                    return false;
                };
                remaining_items = next;
            }
            6 => return false,
            7 => match ai {
                20..=22 => {}
                25 => {
                    if cursor.read_u16_be().is_err() {
                        return false;
                    }
                }
                26 => {
                    if cursor.read_u32_be().is_err() {
                        return false;
                    }
                }
                27 => {
                    if cursor.read_u64_be().is_err() {
                        return false;
                    }
                }
                _ => return false,
            },
            _ => unreachable!(),
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{extract_best_effort_cbor_ids, f16_to_f64, f64_to_f16_exact};

    #[test]
    fn f16_roundtrip_exhaustive_all_finite_values() {
        for bits in 0u16..=u16::MAX {
            let f = f16_to_f64(bits);
            if f.is_finite() {
                let re = f64_to_f16_exact(f).expect("finite f16 must roundtrip");
                assert_eq!(re, bits, "f16 bits mismatch for {bits:#06x} ({f})");
            } else {
                assert!(f64_to_f16_exact(f).is_none());
            }
        }
    }

    #[test]
    fn extract_best_effort_cbor_ids_skips_bad_values_and_restores_cursor() {
        // 1. Non-string "session_id" followed by scalar "id": skips session_id and extracts id.
        let non_str_sid = [
            0xa2, // map(2)
            0x6a, b's', b'e', b's', b's', b'i', b'o', b'n', b'_', b'i', b'd', // "session_id"
            0x82, 0x01, 0x02, // [1, 2]
            0x62, b'i', b'd', // "id"
            0x18, 42, // 42
        ];
        assert_eq!(
            extract_best_effort_cbor_ids(&non_str_sid),
            (Some(json!(42)), None)
        );

        // 2. Non-finite f16/f32/f64 "id" followed by string "session_id": restores cursor & extracts session_id.
        for non_finite in [
            vec![0xf9, 0x7e, 0x00],
            vec![0xfa, 0x7f, 0x80, 0x00, 0x00],
            vec![0xfb, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            vec![0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // < i64::MIN
            vec![0x62, 0xff, 0xfe],                                     // invalid UTF-8
        ] {
            let mut buf = vec![0xa2, 0x62, b'i', b'd'];
            buf.extend_from_slice(&non_finite);
            buf.extend_from_slice(&[
                0x6a, b's', b'e', b's', b's', b'i', b'o', b'n', b'_', b'i', b'd', 0x63, b's',
                b'-', b'9',
            ]);
            assert_eq!(
                extract_best_effort_cbor_ids(&buf),
                (None, Some("s-9".to_string())),
                "failed on {non_finite:02x?}"
            );
        }
    }
}
