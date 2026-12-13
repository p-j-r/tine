//! Pure-Rust, depth-bounded Erlang External Term Format (ETF, version `131`) codec
//! for `serde_json::Value`.
//!
//! String values and map keys are always encoded as `BINARY_EXT` UTF-8 binaries and never
//! allocate new BEAM atoms. Only builtin atoms (`nil`, `true`, `false`) are emitted.

use serde_json::{Map as JsonMap, Number as JsonNumber, Value as JsonValue};

use crate::frame::FrameError;

const ETF_VERSION: u8 = 131;

const NEW_FLOAT_EXT: u8 = 70;
const SMALL_INTEGER_EXT: u8 = 97;
const INTEGER_EXT: u8 = 98;
const ATOM_EXT: u8 = 100;
const SMALL_TUPLE_EXT: u8 = 104;
const LARGE_TUPLE_EXT: u8 = 105;
const NIL_EXT: u8 = 106;
const STRING_EXT: u8 = 107;
const LIST_EXT: u8 = 108;
const BINARY_EXT: u8 = 109;
const SMALL_BIG_EXT: u8 = 110;
const LARGE_BIG_EXT: u8 = 111;
const SMALL_ATOM_EXT: u8 = 115;
const MAP_EXT: u8 = 116;
const ATOM_UTF8_EXT: u8 = 118;
const SMALL_ATOM_UTF8_EXT: u8 = 119;

/// Cap on initial container vector/map preallocation to prevent malformed-length OOMs.
const MAX_PREALLOC: usize = 4_096;

enum EncodeStep<'a> {
    Value(&'a JsonValue),
    RawByte(u8),
    MapKey(&'a str),
}

/// Encodes a [`JsonValue`] into Erlang External Term Format (version `131`).
pub fn encode_etf(val: &JsonValue) -> Result<Vec<u8>, FrameError> {
    let mut out = Vec::with_capacity(64);
    out.push(ETF_VERSION);

    let mut stack = Vec::with_capacity(16);
    stack.push(EncodeStep::Value(val));

    while let Some(step) = stack.pop() {
        match step {
            EncodeStep::RawByte(b) => out.push(b),
            EncodeStep::MapKey(k) => encode_binary_str(k, &mut out)?,
            EncodeStep::Value(v) => match v {
                JsonValue::Null => encode_small_atom_utf8(b"nil", &mut out),
                JsonValue::Bool(true) => encode_small_atom_utf8(b"true", &mut out),
                JsonValue::Bool(false) => encode_small_atom_utf8(b"false", &mut out),
                JsonValue::Number(n) => encode_number(n, &mut out)?,
                JsonValue::String(s) => encode_binary_str(s, &mut out)?,
                JsonValue::Array(arr) => {
                    if arr.is_empty() {
                        out.push(NIL_EXT);
                    } else {
                        let len = u32::try_from(arr.len()).map_err(|_| {
                            FrameError::InvalidFrame("ETF list length exceeds u32".into())
                        })?;
                        out.push(LIST_EXT);
                        out.extend_from_slice(&len.to_be_bytes());
                        stack.push(EncodeStep::RawByte(NIL_EXT));
                        for elem in arr.iter().rev() {
                            stack.push(EncodeStep::Value(elem));
                        }
                    }
                }
                JsonValue::Object(map) => {
                    let len = u32::try_from(map.len()).map_err(|_| {
                        FrameError::InvalidFrame("ETF map length exceeds u32".into())
                    })?;
                    out.push(MAP_EXT);
                    out.extend_from_slice(&len.to_be_bytes());
                    for (k, val) in map.iter().rev() {
                        stack.push(EncodeStep::Value(val));
                        stack.push(EncodeStep::MapKey(k.as_str()));
                    }
                }
            },
        }
    }

    Ok(out)
}

#[inline]
fn encode_small_atom_utf8(atom: &[u8], out: &mut Vec<u8>) {
    out.push(SMALL_ATOM_UTF8_EXT);
    out.push(atom.len() as u8);
    out.extend_from_slice(atom);
}

#[inline]
fn encode_binary_str(s: &str, out: &mut Vec<u8>) -> Result<(), FrameError> {
    let len = u32::try_from(s.len())
        .map_err(|_| FrameError::InvalidFrame("ETF binary string exceeds u32 length".into()))?;
    out.push(BINARY_EXT);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn encode_number(n: &JsonNumber, out: &mut Vec<u8>) -> Result<(), FrameError> {
    if let Some(u) = n.as_u64() {
        if u <= 255 {
            out.push(SMALL_INTEGER_EXT);
            out.push(u as u8);
        } else if let Ok(i) = i32::try_from(u) {
            out.push(INTEGER_EXT);
            out.extend_from_slice(&i.to_be_bytes());
        } else {
            encode_small_big(0, u, out);
        }
        return Ok(());
    }
    if let Some(i) = n.as_i64() {
        if let Ok(i32_val) = i32::try_from(i) {
            out.push(INTEGER_EXT);
            out.extend_from_slice(&i32_val.to_be_bytes());
        } else {
            encode_small_big(1, i.unsigned_abs(), out);
        }
        return Ok(());
    }
    if let Some(f) = n.as_f64() {
        if !f.is_finite() {
            return Err(FrameError::InvalidJson(
                "non-finite float cannot be encoded in ETF".into(),
            ));
        }
        out.push(NEW_FLOAT_EXT);
        out.extend_from_slice(&f.to_be_bytes());
        return Ok(());
    }
    Err(FrameError::InvalidJson("unsupported JSON number".into()))
}

#[inline]
fn encode_small_big(sign: u8, mag: u64, out: &mut Vec<u8>) {
    let le = mag.to_le_bytes();
    let mut len = le.len();
    while len > 1 && le[len - 1] == 0 {
        len -= 1;
    }
    out.push(SMALL_BIG_EXT);
    out.push(len as u8);
    out.push(sign);
    out.extend_from_slice(&le[..len]);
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
            return Err(FrameError::InvalidJson("truncated ETF input".into()));
        }
        let b = self.bytes[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_u16_be(&mut self) -> Result<u16, FrameError> {
        let slice = self.read_slice(2)?;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn read_u32_be(&mut self) -> Result<u32, FrameError> {
        let slice = self.read_slice(4)?;
        Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_i32_be(&mut self) -> Result<i32, FrameError> {
        let slice = self.read_slice(4)?;
        Ok(i32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn read_f64_be(&mut self) -> Result<f64, FrameError> {
        let slice = self.read_slice(8)?;
        Ok(f64::from_be_bytes([
            slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
        ]))
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], FrameError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| FrameError::InvalidJson("ETF length overflow".into()))?;
        if end > self.bytes.len() {
            return Err(FrameError::InvalidJson(format!(
                "truncated ETF input: need {len} bytes, {} remaining",
                self.remaining()
            )));
        }
        let s = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(s)
    }
}

enum ActiveContainer {
    List {
        items: Vec<JsonValue>,
        remaining: usize,
        expect_nil_tail: bool,
    },
    Tuple {
        items: Vec<JsonValue>,
        remaining: usize,
    },
    Map {
        map: JsonMap<String, JsonValue>,
        remaining: usize,
        current_key: Option<String>,
    },
}

/// Decodes an Erlang External Term Format (version `131`) byte slice into a [`JsonValue`],
/// enforcing `max_depth` container nesting and rejecting malformed/truncated packets.
pub fn decode_etf(bytes: &[u8], max_depth: usize) -> Result<JsonValue, FrameError> {
    if bytes.is_empty() {
        return Err(FrameError::InvalidJson("empty ETF buffer".into()));
    }
    let mut cursor = Cursor::new(bytes);
    let version = cursor.read_u8()?;
    if version != ETF_VERSION {
        return Err(FrameError::InvalidJson(format!(
            "unsupported ETF version {version}, expected {ETF_VERSION}"
        )));
    }

    let mut stack: Vec<ActiveContainer> = Vec::new();
    let mut root: Option<JsonValue> = None;

    loop {
        let should_read_term = match stack.last_mut() {
            None => {
                if root.is_some() {
                    break;
                }
                true
            }
            Some(ActiveContainer::List {
                items,
                remaining,
                expect_nil_tail,
            }) => {
                if *remaining == 0 {
                    if *expect_nil_tail {
                        let tail = cursor.read_u8()?;
                        if tail != NIL_EXT {
                            return Err(FrameError::InvalidJson(format!(
                                "improper ETF list tail tag {tail}, expected NIL_EXT ({NIL_EXT})"
                            )));
                        }
                    }
                    let items = std::mem::take(items);
                    stack.pop();
                    deliver_value(JsonValue::Array(items), &mut stack, &mut root);
                    false
                } else {
                    *remaining -= 1;
                    true
                }
            }
            Some(ActiveContainer::Tuple { items, remaining }) => {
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
                        *current_key = Some(key);
                        true
                    }
                } else {
                    true
                }
            }
        };

        if !should_read_term {
            continue;
        }

        let tag = cursor.read_u8()?;
        match tag {
            SMALL_INTEGER_EXT => {
                let v = cursor.read_u8()?;
                deliver_value(JsonValue::Number(v.into()), &mut stack, &mut root);
            }
            INTEGER_EXT => {
                let v = cursor.read_i32_be()?;
                deliver_value(JsonValue::Number(v.into()), &mut stack, &mut root);
            }
            SMALL_BIG_EXT => {
                let n = cursor.read_u8()? as usize;
                let num = decode_bignum(&mut cursor, n)?;
                deliver_value(JsonValue::Number(num), &mut stack, &mut root);
            }
            LARGE_BIG_EXT => {
                let n = cursor.read_u32_be()? as usize;
                let num = decode_bignum(&mut cursor, n)?;
                deliver_value(JsonValue::Number(num), &mut stack, &mut root);
            }
            NEW_FLOAT_EXT => {
                let f = cursor.read_f64_be()?;
                let num = JsonNumber::from_f64(f).ok_or_else(|| {
                    FrameError::InvalidJson(format!("non-finite float in ETF: {f}"))
                })?;
                deliver_value(JsonValue::Number(num), &mut stack, &mut root);
            }
            ATOM_UTF8_EXT | SMALL_ATOM_UTF8_EXT | ATOM_EXT | SMALL_ATOM_EXT => {
                let s = decode_atom_string(tag, &mut cursor)?;
                let val = match s.as_str() {
                    "true" => JsonValue::Bool(true),
                    "false" => JsonValue::Bool(false),
                    "nil" | "null" | "undefined" => JsonValue::Null,
                    _ => JsonValue::String(s),
                };
                deliver_value(val, &mut stack, &mut root);
            }
            BINARY_EXT => {
                let len = cursor.read_u32_be()? as usize;
                let raw = cursor.read_slice(len)?;
                let s = std::str::from_utf8(raw).map_err(|e| {
                    FrameError::InvalidJson(format!("ETF binary is not valid UTF-8: {e}"))
                })?;
                deliver_value(JsonValue::String(s.to_owned()), &mut stack, &mut root);
            }
            NIL_EXT => {
                bump_depth(&stack, max_depth)?;
                deliver_value(JsonValue::Array(Vec::new()), &mut stack, &mut root);
            }
            STRING_EXT => {
                bump_depth(&stack, max_depth)?;
                let len = cursor.read_u16_be()? as usize;
                let raw = cursor.read_slice(len)?;
                let mut arr = Vec::with_capacity(raw.len().min(MAX_PREALLOC));
                for &b in raw {
                    arr.push(JsonValue::Number(b.into()));
                }
                deliver_value(JsonValue::Array(arr), &mut stack, &mut root);
            }
            LIST_EXT => {
                bump_depth(&stack, max_depth)?;
                let len = cursor.read_u32_be()? as usize;
                // Each element takes >= 1 byte plus 1 byte for the NIL_EXT tail.
                if len.checked_add(1).is_none_or(|min| min > cursor.remaining()) {
                    return Err(FrameError::InvalidJson(format!(
                        "ETF list length {len} exceeds remaining {} bytes",
                        cursor.remaining()
                    )));
                }
                stack.push(ActiveContainer::List {
                    items: Vec::with_capacity(len.min(MAX_PREALLOC)),
                    remaining: len,
                    expect_nil_tail: true,
                });
            }
            SMALL_TUPLE_EXT => {
                bump_depth(&stack, max_depth)?;
                let arity = cursor.read_u8()? as usize;
                if arity > cursor.remaining() {
                    return Err(FrameError::InvalidJson(format!(
                        "ETF tuple arity {arity} exceeds remaining {} bytes",
                        cursor.remaining()
                    )));
                }
                stack.push(ActiveContainer::Tuple {
                    items: Vec::with_capacity(arity.min(MAX_PREALLOC)),
                    remaining: arity,
                });
            }
            LARGE_TUPLE_EXT => {
                bump_depth(&stack, max_depth)?;
                let arity = cursor.read_u32_be()? as usize;
                if arity > cursor.remaining() {
                    return Err(FrameError::InvalidJson(format!(
                        "ETF large tuple arity {arity} exceeds remaining {} bytes",
                        cursor.remaining()
                    )));
                }
                stack.push(ActiveContainer::Tuple {
                    items: Vec::with_capacity(arity.min(MAX_PREALLOC)),
                    remaining: arity,
                });
            }
            MAP_EXT => {
                bump_depth(&stack, max_depth)?;
                let arity = cursor.read_u32_be()? as usize;
                // Each map pair has >= 2 bytes (key tag/len + value tag).
                if arity.checked_mul(2).is_none_or(|min| min > cursor.remaining()) {
                    return Err(FrameError::InvalidJson(format!(
                        "ETF map arity {arity} exceeds remaining {} bytes",
                        cursor.remaining()
                    )));
                }
                stack.push(ActiveContainer::Map {
                    map: JsonMap::with_capacity(arity.min(MAX_PREALLOC)),
                    remaining: arity,
                    current_key: None,
                });
            }
            other => {
                return Err(FrameError::InvalidJson(format!(
                    "unsupported ETF tag {other}"
                )));
            }
        }
    }

    if cursor.remaining() != 0 {
        return Err(FrameError::InvalidJson(format!(
            "trailing {} bytes after ETF term",
            cursor.remaining()
        )));
    }

    root.ok_or_else(|| FrameError::InvalidJson("missing root ETF term".into()))
}

#[inline]
fn bump_depth(stack: &[ActiveContainer], max_depth: usize) -> Result<(), FrameError> {
    let next = stack.len().saturating_add(1);
    if next > max_depth {
        return Err(FrameError::JsonNestingExceeded {
            depth: next,
            max: max_depth,
        });
    }
    Ok(())
}

#[inline]
fn deliver_value(
    val: JsonValue,
    stack: &mut [ActiveContainer],
    root: &mut Option<JsonValue>,
) {
    match stack.last_mut() {
        None => *root = Some(val),
        Some(ActiveContainer::List { items, .. })
        | Some(ActiveContainer::Tuple { items, .. }) => items.push(val),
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
    let tag = cursor.read_u8()?;
    match tag {
        BINARY_EXT => {
            let len = cursor.read_u32_be()? as usize;
            let raw = cursor.read_slice(len)?;
            std::str::from_utf8(raw)
                .map(str::to_owned)
                .map_err(|e| FrameError::InvalidJson(format!("ETF map key is not valid UTF-8: {e}")))
        }
        ATOM_UTF8_EXT | SMALL_ATOM_UTF8_EXT | ATOM_EXT | SMALL_ATOM_EXT => {
            decode_atom_string(tag, cursor)
        }
        other => Err(FrameError::InvalidJson(format!(
            "ETF map key must be binary or atom, got tag {other}"
        ))),
    }
}

fn decode_atom_string(tag: u8, cursor: &mut Cursor<'_>) -> Result<String, FrameError> {
    match tag {
        ATOM_UTF8_EXT => {
            let len = cursor.read_u16_be()? as usize;
            let raw = cursor.read_slice(len)?;
            std::str::from_utf8(raw)
                .map(str::to_owned)
                .map_err(|e| FrameError::InvalidJson(format!("invalid UTF-8 in ETF atom: {e}")))
        }
        SMALL_ATOM_UTF8_EXT => {
            let len = cursor.read_u8()? as usize;
            let raw = cursor.read_slice(len)?;
            std::str::from_utf8(raw)
                .map(str::to_owned)
                .map_err(|e| FrameError::InvalidJson(format!("invalid UTF-8 in ETF atom: {e}")))
        }
        ATOM_EXT => {
            let len = cursor.read_u16_be()? as usize;
            let raw = cursor.read_slice(len)?;
            Ok(raw.iter().map(|&b| b as char).collect())
        }
        SMALL_ATOM_EXT => {
            let len = cursor.read_u8()? as usize;
            let raw = cursor.read_slice(len)?;
            Ok(raw.iter().map(|&b| b as char).collect())
        }
        _ => Err(FrameError::InvalidJson(format!(
            "unexpected ETF atom tag {tag}"
        ))),
    }
}

fn decode_bignum(cursor: &mut Cursor<'_>, n: usize) -> Result<JsonNumber, FrameError> {
    let need = 1usize
        .checked_add(n)
        .ok_or_else(|| FrameError::InvalidJson("ETF bignum length overflow".into()))?;
    if need > cursor.remaining() {
        return Err(FrameError::InvalidJson(format!(
            "ETF bignum length {n} exceeds remaining {} bytes",
            cursor.remaining()
        )));
    }
    let sign = cursor.read_u8()?;
    let mag_bytes = cursor.read_slice(n)?;

    if sign > 1 {
        return Err(FrameError::InvalidJson(format!(
            "invalid ETF bignum sign byte {sign}"
        )));
    }

    if mag_bytes.iter().skip(8).any(|&b| b != 0) {
        return Err(FrameError::InvalidJson(
            "ETF bignum exceeds 64-bit integer range".into(),
        ));
    }

    let mut le = [0u8; 8];
    let copy_len = mag_bytes.len().min(8);
    le[..copy_len].copy_from_slice(&mag_bytes[..copy_len]);
    let mag = u64::from_le_bytes(le);

    if sign == 0 {
        Ok(JsonNumber::from(mag))
    } else if mag == 0 {
        Ok(JsonNumber::from(0i64))
    } else {
        let min_mag = (i64::MAX as u64) + 1;
        if mag > min_mag {
            return Err(FrameError::InvalidJson(
                "negative ETF bignum below i64::MIN".into(),
            ));
        }
        let val = if mag == min_mag {
            i64::MIN
        } else {
            -(mag as i64)
        };
        Ok(JsonNumber::from(val))
    }
}
