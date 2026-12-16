//! Pure-Rust shared host-reply validators and wire method descriptors (`P13`, `F10`).
//!
//! Used identically by:
//! - `tine_std::cx` (`tine_oracle` / `rustc` reference runtime)
//! - `tine_vm` (host-call continuation decoding)
//! - `tine_host` (`HostServer::resume_session_once` pre-log validation)
//! - `tine_ifgen` (`docs/wire-protocol.md` generated wire method table)
//!
//! Zero external JSON-Schema crates, zero `unsafe`, and compatible with `--no-default-features`.

use std::fmt;

use crate::collections::BTreeMap;
use crate::cx::{
    BlameLine, ChangeStatus, CheckRun, CommandCheckMetadata, CommandCheckResult, Diagnostic,
    DirEntry, ExecResult, JudgeAnswer, JudgeResponse, LogEntry, Metadata, Report, RevisionRef,
    SearchHit, SubmitStatus, TranscriptProposeResult, TranscriptStats, TranscriptTurn, VcDirEntry,
    VcMetadata,
};
use crate::error::TineError;
use crate::json::Value as TineValue;

/// Errors returned when validating a host reply envelope or method payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplyDecodeError {
    /// Validly formed `{ "ok": false, "error": { "message": ..., "code"?: ... } }` error
    /// intended for guest `Result::Err(TineError)`.
    GuestError {
        code: Option<String>,
        message: String,
    },
    /// Malformed reply envelope or payload schema mismatch (`"<cap>.<method>: expected ..., got ..."`).
    /// Must NOT become a catchable guest `TineError` or be recorded into a replay log.
    BadReply(String),
}

impl ReplyDecodeError {
    /// Constructs a [`ReplyDecodeError::BadReply`] with canonical formatting.
    pub fn bad_reply(cap: &str, method: &str, expected: &str, actual: &str) -> Self {
        Self::BadReply(format!("{cap}.{method}: expected {expected}, got {actual}"))
    }

    /// Returns `true` if this error is a structural [`ReplyDecodeError::BadReply`].
    pub fn is_bad_reply(&self) -> bool {
        matches!(self, Self::BadReply(_))
    }

    /// Returns the error message if this is [`ReplyDecodeError::BadReply`].
    pub fn bad_reply_message(&self) -> Option<&str> {
        match self {
            Self::BadReply(msg) => Some(msg.as_str()),
            Self::GuestError { .. } => None,
        }
    }

    /// Extracts the underlying message string regardless of variant.
    pub fn into_message(self) -> String {
        match self {
            Self::GuestError { message, .. } | Self::BadReply(message) => message,
        }
    }

    /// Maps a [`ReplyDecodeError::GuestError`] into the guest-facing [`TineError`].
    pub fn into_tine_error(self) -> TineError {
        match self {
            Self::GuestError { code, message } => {
                guest_error_to_tine_error(code.as_deref(), message)
            }
            Self::BadReply(msg) => TineError::Host(msg),
        }
    }
}

impl fmt::Display for ReplyDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GuestError {
                code: Some(code),
                message,
            } => write!(f, "guest error ({code}): {message}"),
            Self::GuestError {
                code: None,
                message,
            } => write!(f, "guest error: {message}"),
            Self::BadReply(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ReplyDecodeError {}

/// Maps a guest-level error `(code, message)` to [`TineError`].
pub fn guest_error_to_tine_error(code: Option<&str>, message: String) -> TineError {
    match code {
        Some(c) => TineError::from_wot_code(c, message),
        None => TineError::Host(message),
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::json::Value {}
    impl Sealed for serde_json::Value {}
}

/// Sealed JSON representation trait implemented for both [`crate::json::Value`] and
/// [`serde_json::Value`] so validation logic runs identically on either without lossy pre-conversion.
pub trait ReplyJson: Sized + sealed::Sealed {
    #[doc(hidden)]
    fn is_null_val(&self) -> bool;
    #[doc(hidden)]
    fn is_object_val(&self) -> bool;
    #[doc(hidden)]
    fn as_bool_val(&self) -> Option<bool>;
    #[doc(hidden)]
    fn as_i64_strict(&self) -> Option<i64>;
    #[doc(hidden)]
    fn as_u64_strict(&self) -> Option<u64>;
    #[doc(hidden)]
    fn as_f64_strict(&self) -> Option<f64>;
    #[doc(hidden)]
    fn as_str_val(&self) -> Option<&str>;
    #[doc(hidden)]
    fn as_array_val(&self) -> Option<&[Self]>;
    #[doc(hidden)]
    fn object_entries(&self) -> Option<Vec<(&str, &Self)>>;
    #[doc(hidden)]
    fn get_field(&self, key: &str) -> Option<&Self>;
    #[doc(hidden)]
    fn to_tine_json(&self) -> TineValue;
    #[doc(hidden)]
    fn describe(&self) -> String;
}

impl ReplyJson for TineValue {
    fn is_null_val(&self) -> bool {
        matches!(self, TineValue::Null)
    }
    fn is_object_val(&self) -> bool {
        matches!(self, TineValue::Object(_))
    }
    fn as_bool_val(&self) -> Option<bool> {
        match self {
            TineValue::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_i64_strict(&self) -> Option<i64> {
        match self {
            TineValue::Int(i) => Some(*i),
            _ => None,
        }
    }
    fn as_u64_strict(&self) -> Option<u64> {
        match self {
            TineValue::Int(i) => u64::try_from(*i).ok(),
            _ => None,
        }
    }
    fn as_f64_strict(&self) -> Option<f64> {
        match self {
            TineValue::Int(i) => Some(*i as f64),
            TineValue::Float(f) if f.is_finite() => Some(*f),
            _ => None,
        }
    }
    fn as_str_val(&self) -> Option<&str> {
        match self {
            TineValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_array_val(&self) -> Option<&[Self]> {
        match self {
            TineValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }
    fn object_entries(&self) -> Option<Vec<(&str, &Self)>> {
        match self {
            TineValue::Object(map) => Some(map.iter().map(|(k, v)| (k.as_str(), v)).collect()),
            _ => None,
        }
    }
    fn get_field(&self, key: &str) -> Option<&Self> {
        match self {
            TineValue::Object(map) => map.get(key),
            _ => None,
        }
    }
    fn to_tine_json(&self) -> TineValue {
        self.clone()
    }
    fn describe(&self) -> String {
        match self {
            TineValue::Null => "null".to_string(),
            TineValue::Bool(b) => format!("bool({b})"),
            TineValue::Int(i) => format!("int({i})"),
            TineValue::Float(f) => format!("float({f})"),
            TineValue::String(s) => format!("string({})", preview_str(s)),
            TineValue::Array(a) => format!("array(len={})", a.len()),
            TineValue::Object(m) => format!("object(len={})", m.len()),
        }
    }
}

impl ReplyJson for serde_json::Value {
    fn is_null_val(&self) -> bool {
        matches!(self, serde_json::Value::Null)
    }
    fn is_object_val(&self) -> bool {
        matches!(self, serde_json::Value::Object(_))
    }
    fn as_bool_val(&self) -> Option<bool> {
        match self {
            serde_json::Value::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_i64_strict(&self) -> Option<i64> {
        match self {
            serde_json::Value::Number(n) => n.as_i64(),
            _ => None,
        }
    }
    fn as_u64_strict(&self) -> Option<u64> {
        match self {
            serde_json::Value::Number(n) => n.as_u64(),
            _ => None,
        }
    }
    fn as_f64_strict(&self) -> Option<f64> {
        match self {
            serde_json::Value::Number(n) => n.as_f64().filter(|f| f.is_finite()),
            _ => None,
        }
    }
    fn as_str_val(&self) -> Option<&str> {
        match self {
            serde_json::Value::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_array_val(&self) -> Option<&[Self]> {
        match self {
            serde_json::Value::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }
    fn object_entries(&self) -> Option<Vec<(&str, &Self)>> {
        match self {
            serde_json::Value::Object(map) => {
                Some(map.iter().map(|(k, v)| (k.as_str(), v)).collect())
            }
            _ => None,
        }
    }
    fn get_field(&self, key: &str) -> Option<&Self> {
        match self {
            serde_json::Value::Object(map) => map.get(key),
            _ => None,
        }
    }
    fn to_tine_json(&self) -> TineValue {
        TineValue::from_serde_json(self.clone())
    }
    fn describe(&self) -> String {
        match self {
            serde_json::Value::Null => "null".to_string(),
            serde_json::Value::Bool(b) => format!("bool({b})"),
            serde_json::Value::Number(n) => {
                if n.is_i64() || n.is_u64() {
                    format!("int({n})")
                } else {
                    format!("float({n})")
                }
            }
            serde_json::Value::String(s) => format!("string({})", preview_str(s)),
            serde_json::Value::Array(a) => format!("array(len={})", a.len()),
            serde_json::Value::Object(m) => format!("object(len={})", m.len()),
        }
    }
}

fn preview_str(s: &str) -> String {
    let mut out = String::new();
    for (count, ch) in s.chars().enumerate() {
        if count >= 32 {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    format!("{out:?}")
}

#[inline]
fn bad(cap: &str, method: &str, expected: &str, actual: &str) -> ReplyDecodeError {
    ReplyDecodeError::bad_reply(cap, method, expected, actual)
}

fn req_object<'a, V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &'a V,
    ctx: &str,
) -> Result<&'a V, ReplyDecodeError> {
    if val.is_object_val() {
        Ok(val)
    } else {
        Err(bad(cap, method, ctx, &val.describe()))
    }
}

fn req_field<'a, V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &'a V,
    key: &str,
    expected_desc: &str,
) -> Result<&'a V, ReplyDecodeError> {
    obj.get_field(key).ok_or_else(|| {
        bad(
            cap,
            method,
            expected_desc,
            &format!("missing field `{key}`"),
        )
    })
}

fn req_bool<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<bool, ReplyDecodeError> {
    let desc = format!("bool field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    v.as_bool_val()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))
}

fn req_str<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<String, ReplyDecodeError> {
    let desc = format!("string field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    v.as_str_val()
        .map(str::to_owned)
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))
}

fn opt_str<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<Option<String>, ReplyDecodeError> {
    let Some(v) = obj.get_field(key) else {
        return Ok(None);
    };
    if v.is_null_val() {
        return Ok(None);
    }
    v.as_str_val()
        .map(|s| Some(s.to_owned()))
        .ok_or_else(|| bad(cap, method, &format!("optional string field `{key}`"), &v.describe()))
}

fn req_u64<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<u64, ReplyDecodeError> {
    let desc = format!("u64 field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    v.as_u64_strict()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))
}

fn req_opt_u64<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<Option<u64>, ReplyDecodeError> {
    let desc = format!("u64 or null field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    if v.is_null_val() {
        return Ok(None);
    }
    v.as_u64_strict()
        .map(Some)
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))
}

fn req_u32<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<u32, ReplyDecodeError> {
    let desc = format!("u32 field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    let u = v
        .as_u64_strict()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))?;
    u32::try_from(u).map_err(|_| bad(cap, method, &desc, &v.describe()))
}

fn req_i32<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<i32, ReplyDecodeError> {
    let desc = format!("i32 field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    let i = v
        .as_i64_strict()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))?;
    i32::try_from(i).map_err(|_| bad(cap, method, &desc, &v.describe()))
}

fn req_f64<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<f64, ReplyDecodeError> {
    let desc = format!("finite f64 field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    v.as_f64_strict()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))
}

fn opt_bool<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<Option<bool>, ReplyDecodeError> {
    let Some(v) = obj.get_field(key) else {
        return Ok(None);
    };
    if v.is_null_val() {
        return Ok(None);
    }
    v.as_bool_val()
        .map(Some)
        .ok_or_else(|| bad(cap, method, &format!("optional bool field `{key}`"), &v.describe()))
}

fn opt_value<V: ReplyJson>(obj: &V, key: &str) -> Option<TineValue> {
    match obj.get_field(key) {
        None => None,
        Some(v) if v.is_null_val() => None,
        Some(v) => Some(v.to_tine_json()),
    }
}

fn req_json_map<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<BTreeMap<String, TineValue>, ReplyDecodeError> {
    let desc = format!("object field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    let entries = v
        .object_entries()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))?;
    let mut out = BTreeMap::new();
    for (k, val) in entries {
        out.insert(k.to_owned(), val.to_tine_json());
    }
    Ok(out)
}

fn opt_json_map<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<Option<BTreeMap<String, TineValue>>, ReplyDecodeError> {
    let Some(v) = obj.get_field(key) else {
        return Ok(None);
    };
    if v.is_null_val() {
        return Ok(None);
    }
    let entries = v.object_entries().ok_or_else(|| {
        bad(
            cap,
            method,
            &format!("optional object field `{key}`"),
            &v.describe(),
        )
    })?;
    let mut out = BTreeMap::new();
    for (k, val) in entries {
        out.insert(k.to_owned(), val.to_tine_json());
    }
    Ok(Some(out))
}

fn req_usize<V: ReplyJson>(
    cap: &str,
    method: &str,
    obj: &V,
    key: &str,
) -> Result<usize, ReplyDecodeError> {
    let desc = format!("usize field `{key}`");
    let v = req_field(cap, method, obj, key, &desc)?;
    let u = v
        .as_u64_strict()
        .ok_or_else(|| bad(cap, method, &desc, &v.describe()))?;
    usize::try_from(u).map_err(|_| bad(cap, method, &desc, &v.describe()))
}

fn req_string_array<V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &V,
    ctx: &str,
) -> Result<Vec<String>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad(cap, method, ctx, &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item.as_str_val().ok_or_else(|| {
            bad(
                cap,
                method,
                &format!("string at {ctx}[{idx}]"),
                &item.describe(),
            )
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn decode_byte_array<V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &V,
    ctx: &str,
) -> Result<Vec<u8>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad(cap, method, ctx, &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let u = item.as_u64_strict().ok_or_else(|| {
            bad(
                cap,
                method,
                &format!("u8 integer at {ctx}[{idx}]"),
                &item.describe(),
            )
        })?;
        let b = u8::try_from(u).map_err(|_| {
            bad(
                cap,
                method,
                &format!("u8 (0..=255) at {ctx}[{idx}]"),
                &item.describe(),
            )
        })?;
        out.push(b);
    }
    Ok(out)
}

fn parse_strict_u64_or_digits<V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &V,
) -> Result<u64, ReplyDecodeError> {
    if let Some(u) = val.as_u64_strict() {
        return Ok(u);
    }
    if let Some(s) = val.as_str_val() {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            return s.parse::<u64>().map_err(|_| {
                bad(cap, method, "u64 or decimal u64 string", &val.describe())
            });
        }
        return Err(bad(
            cap,
            method,
            "u64 or decimal u64 string",
            &val.describe(),
        ));
    }
    Err(bad(
        cap,
        method,
        "u64 or decimal u64 string",
        &val.describe(),
    ))
}

/// Result of validating the outer `{ ok, value?, error? }` host reply envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedHostReply<'a, V> {
    /// Reply carried a JSON `"value"` field (borrowing `&val` directly).
    Value(&'a V),
    /// `vc.read` reply signaled binary `RawPayload` delivery (`bytes_in_payload: true`).
    VcReadRawPayload { object_id: Option<String> },
}

/// Validates the outer `{ ok, value?, error? }` envelope of a `resume.reply` message.
///
/// - `reply` must be a JSON object with boolean `"ok"`.
/// - When `ok == true`: `"error"` must be absent or `null`, and `"value"` must be present
///   (except `vc.read` with `has_raw_payload == true` and top-level `bytes_in_payload: true`,
///   or `"value": { "bytes_in_payload": true, "object_id"?: ... }` for binary `RawPayload`).
/// - When `ok == false`: `"value"` must be absent or `null`, `"error"` must be an object
///   with required string `"message"` and optional string `"code"`.
pub fn parse_host_reply<'a, V: ReplyJson>(
    cap: &str,
    method: &str,
    reply: &'a V,
    has_raw_payload: bool,
) -> Result<ParsedHostReply<'a, V>, ReplyDecodeError> {
    let obj = req_object(cap, method, reply, "reply object")?;
    let ok = req_bool(cap, method, obj, "ok")?;

    if ok {
        if let Some(err_val) = obj.get_field("error")
            && !err_val.is_null_val()
        {
            return Err(bad(
                cap,
                method,
                "absent or null `error` when `ok` is true",
                &err_val.describe(),
            ));
        }

        if cap == "vc" && method == "read" {
            match obj.get_field("value") {
                Some(val) => {
                    if val.is_object_val()
                        && let Some(bip_val) = val.get_field("bytes_in_payload")
                    {
                        let bip = bip_val.as_bool_val().ok_or_else(|| {
                            bad(
                                cap,
                                method,
                                "bool field `bytes_in_payload`",
                                &bip_val.describe(),
                            )
                        })?;
                        if bip {
                            if let Some(bytes_val) = val.get_field("bytes")
                                && !bytes_val.is_null_val()
                            {
                                return Err(bad(
                                    cap,
                                    method,
                                    "absent or null `bytes` when `bytes_in_payload` is true",
                                    &bytes_val.describe(),
                                ));
                            }
                            if let Some(b64_val) = val.get_field("bytes_b64")
                                && !b64_val.is_null_val()
                            {
                                return Err(bad(
                                    cap,
                                    method,
                                    "absent or null `bytes_b64` when `bytes_in_payload` is true",
                                    &b64_val.describe(),
                                ));
                            }
                            let object_id = opt_str(cap, method, val, "object_id")?;
                            return Ok(ParsedHostReply::VcReadRawPayload { object_id });
                        }
                    }
                    if has_raw_payload {
                        if val.is_null_val()
                            && obj
                                .get_field("bytes_in_payload")
                                .and_then(|v| v.as_bool_val())
                                == Some(true)
                        {
                            let object_id = opt_str(cap, method, obj, "object_id")?;
                            return Ok(ParsedHostReply::VcReadRawPayload { object_id });
                        }
                        return Err(bad(
                            cap,
                            method,
                            "`value: { bytes_in_payload: true }` when raw payload is supplied",
                            &val.describe(),
                        ));
                    }
                    return Ok(ParsedHostReply::Value(val));
                }
                None => {
                    if has_raw_payload
                        && obj
                            .get_field("bytes_in_payload")
                            .and_then(|v| v.as_bool_val())
                            == Some(true)
                    {
                        let object_id = opt_str(cap, method, obj, "object_id")?;
                        return Ok(ParsedHostReply::VcReadRawPayload { object_id });
                    }
                    return Err(bad(
                        cap,
                        method,
                        "field `value` when `ok` is true",
                        "missing field `value`",
                    ));
                }
            }
        }

        if has_raw_payload {
            return Err(bad(
                cap,
                method,
                "empty raw payload",
                "non-empty raw payload",
            ));
        }

        let val = req_field(cap, method, obj, "value", "field `value` when `ok` is true")?;
        Ok(ParsedHostReply::Value(val))
    } else {
        if has_raw_payload {
            return Err(bad(
                cap,
                method,
                "empty raw payload when `ok` is false",
                "non-empty raw payload",
            ));
        }
        if let Some(v) = obj.get_field("value")
            && !v.is_null_val()
        {
            return Err(bad(
                cap,
                method,
                "absent or null `value` when `ok` is false",
                &v.describe(),
            ));
        }
        let err_val = req_field(cap, method, obj, "error", "object field `error` when `ok` is false")?;
        let err_obj = req_object(cap, method, err_val, "object field `error`")?;
        let message = req_str(cap, method, err_obj, "message")?;
        let code = opt_str(cap, method, err_obj, "code")?;
        Err(ReplyDecodeError::GuestError { code, message })
    }
}

/// Decoded reply for `Dir::file`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDirFile {
    pub path: String,
    pub writable: bool,
}

/// Decoded reply for `Dir::subdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedDirSubdir {
    pub root: String,
    pub writable: bool,
}

/// Decoded reply for `Agents::spawn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAgentSpawn {
    pub id: String,
}

/// Decoded reply for `agents.join_any`.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedJoinAny {
    pub index: usize,
    pub report: Report,
}

/// Decoded reply for `vc.repo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVcRepo {
    pub repo: Option<String>,
    pub writable: bool,
}

/// Decoded reply for `vc.at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVcAt {
    pub rev: Option<String>,
    pub writable: bool,
}

/// Decoded reply for `vc.subdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedVcSubdir {
    pub root: Option<String>,
    pub writable: bool,
}

/// Decoded `vc.read` payload reference or inline bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedVcRead {
    Bytes(Vec<u8>),
    PayloadRef { object_id: Option<String> },
}

/// Optional contextual bounds used when validating dynamic reply shapes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplyValidateOpts {
    pub expected_count: Option<usize>,
    pub remaining_count: Option<usize>,
    pub rand_range_bounds: Option<(u64, u64)>,
}

/// Decodes a unit reply (`null`), used by `write`, `write_bytes`, `create_dir_all`,
/// `remove_file`, `rename`, and `agents.send`.
pub fn decode_unit<V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &V,
) -> Result<(), ReplyDecodeError> {
    if val.is_null_val() {
        Ok(())
    } else {
        Err(bad(cap, method, "null", &val.describe()))
    }
}

/// Decodes `repo.glob` / `work.glob` (`Vec<String>`).
pub fn decode_dir_glob<V: ReplyJson>(
    cap: &str,
    val: &V,
) -> Result<Vec<String>, ReplyDecodeError> {
    req_string_array(cap, "glob", val, "array of strings")
}

/// Decodes `repo.read_to_string` / `work.read_to_string` (`String`).
pub fn decode_dir_read_to_string<V: ReplyJson>(
    cap: &str,
    val: &V,
) -> Result<String, ReplyDecodeError> {
    val.as_str_val()
        .map(str::to_owned)
        .ok_or_else(|| bad(cap, "read_to_string", "string", &val.describe()))
}

/// Decodes `repo.read` / `work.read` (`Vec<u8>`).
pub fn decode_dir_read<V: ReplyJson>(cap: &str, val: &V) -> Result<Vec<u8>, ReplyDecodeError> {
    decode_byte_array(cap, "read", val, "byte array")
}

/// Decodes `repo.metadata` / `work.metadata` (`Metadata`).
pub fn decode_dir_metadata<V: ReplyJson>(
    cap: &str,
    val: &V,
) -> Result<Metadata, ReplyDecodeError> {
    let obj = req_object(cap, "metadata", val, "Metadata object")?;
    Ok(Metadata {
        is_file: req_bool(cap, "metadata", obj, "is_file")?,
        is_dir: req_bool(cap, "metadata", obj, "is_dir")?,
        len: req_u64(cap, "metadata", obj, "len")?,
    })
}

/// Decodes `repo.exists` / `work.exists` (`bool`).
pub fn decode_dir_exists<V: ReplyJson>(cap: &str, val: &V) -> Result<bool, ReplyDecodeError> {
    val.as_bool_val()
        .ok_or_else(|| bad(cap, "exists", "bool", &val.describe()))
}

/// Decodes `repo.read_dir` / `work.read_dir` (`Vec<DirEntry>`).
pub fn decode_dir_read_dir<V: ReplyJson>(
    cap: &str,
    val: &V,
) -> Result<Vec<DirEntry>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad(cap, "read_dir", "array of DirEntry objects", &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            cap,
            "read_dir",
            item,
            &format!("DirEntry object at [{idx}]"),
        )?;
        out.push(DirEntry {
            name: req_str(cap, "read_dir", obj, "name")?,
            path: req_str(cap, "read_dir", obj, "path")?,
            is_file: req_bool(cap, "read_dir", obj, "is_file")?,
            is_dir: req_bool(cap, "read_dir", obj, "is_dir")?,
        });
    }
    Ok(out)
}

/// Decodes `repo.file` / `work.file`.
pub fn decode_dir_file<V: ReplyJson>(
    cap: &str,
    val: &V,
) -> Result<DecodedDirFile, ReplyDecodeError> {
    let obj = req_object(cap, "file", val, "{ path, writable } object")?;
    Ok(DecodedDirFile {
        path: req_str(cap, "file", obj, "path")?,
        writable: req_bool(cap, "file", obj, "writable")?,
    })
}

/// Decodes `repo.subdir` / `work.subdir`.
pub fn decode_dir_subdir<V: ReplyJson>(
    cap: &str,
    val: &V,
) -> Result<DecodedDirSubdir, ReplyDecodeError> {
    let obj = req_object(cap, "subdir", val, "{ root, writable } object")?;
    Ok(DecodedDirSubdir {
        root: req_str(cap, "subdir", obj, "root")?,
        writable: req_bool(cap, "subdir", obj, "writable")?,
    })
}

/// Decodes a [`Report`] object with strict presence and exact type checks on all 6 fields.
pub fn decode_report<V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &V,
) -> Result<Report, ReplyDecodeError> {
    let obj = req_object(cap, method, val, "Report object")?;
    let found = req_bool(cap, method, obj, "found")?;
    let summary = req_str(cap, method, obj, "summary")?;
    let text = req_str(cap, method, obj, "text")?;
    let status = req_str(cap, method, obj, "status")?;
    let ok = req_bool(cap, method, obj, "ok")?;
    let data = req_field(cap, method, obj, "data", "field `data`")?.to_tine_json();
    Ok(Report {
        found,
        summary,
        text,
        status,
        ok,
        data,
    })
}

/// Decodes `agents.spawn`.
pub fn decode_agents_spawn<V: ReplyJson>(val: &V) -> Result<DecodedAgentSpawn, ReplyDecodeError> {
    let obj = req_object("agents", "spawn", val, "{ id } object")?;
    Ok(DecodedAgentSpawn {
        id: req_str("agents", "spawn", obj, "id")?,
    })
}

/// Decodes `agents.wait` (`Report`).
pub fn decode_agents_wait<V: ReplyJson>(val: &V) -> Result<Report, ReplyDecodeError> {
    decode_report("agents", "wait", val)
}

/// Decodes `agents.join_all`.
///
/// Enforces `arr.len() == expected_count` when provided, and NEVER falls back to the outer
/// array item when `"report"` is `null`.
pub fn decode_agents_join_all<V: ReplyJson>(
    val: &V,
    expected_count: Option<usize>,
) -> Result<Vec<crate::Result<Report>>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad("agents", "join_all", "array of join_all items", &val.describe()))?;
    if let Some(expected) = expected_count
        && arr.len() != expected
    {
        return Err(bad(
            "agents",
            "join_all",
            &format!("array of length {expected}"),
            &format!("array(len={})", arr.len()),
        ));
    }

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            "agents",
            "join_all",
            item,
            &format!("object item at [{idx}]"),
        )?;

        if let Some(report_val) = obj.get_field("report") {
            let is_err_envelope = obj.get_field("ok").and_then(|v| v.as_bool_val()) == Some(false)
                && obj.get_field("error").is_some()
                && report_val.is_null_val();
            if is_err_envelope {
                let err = decode_join_all_error_item(idx, obj)?;
                out.push(Err(err));
                continue;
            }
            if report_val.is_null_val() {
                return Err(bad(
                    "agents",
                    "join_all",
                    &format!("non-null Report object at item[{idx}].report"),
                    "null",
                ));
            }
            if let Some(ok_val) = obj.get_field("ok") {
                match ok_val.as_bool_val() {
                    Some(true) => {}
                    _ => {
                        return Err(bad(
                            "agents",
                            "join_all",
                            &format!("bool `true` at item[{idx}].ok"),
                            &ok_val.describe(),
                        ));
                    }
                }
            }
            if let Some(err_val) = obj.get_field("error")
                && !err_val.is_null_val()
            {
                return Err(bad(
                    "agents",
                    "join_all",
                    &format!("absent or null item[{idx}].error when `report` is present"),
                    &err_val.describe(),
                ));
            }
            let report = decode_report("agents", "join_all", report_val)?;
            out.push(Ok(report));
        } else if obj.get_field("error").is_some()
            || (obj.get_field("ok").and_then(|v| v.as_bool_val()) == Some(false)
                && obj.get_field("found").is_none())
        {
            let ok = req_bool("agents", "join_all", obj, "ok")?;
            if ok {
                return Err(bad(
                    "agents",
                    "join_all",
                    &format!("Report field `report` at item[{idx}] when `ok` is true"),
                    "missing field `report`",
                ));
            }
            let err = decode_join_all_error_item(idx, obj)?;
            out.push(Err(err));
        } else {
            let report = decode_report("agents", "join_all", obj)?;
            out.push(Ok(report));
        }
    }
    Ok(out)
}

fn decode_join_all_error_item<V: ReplyJson>(idx: usize, obj: &V) -> Result<TineError, ReplyDecodeError> {
    let err_val = obj.get_field("error").ok_or_else(|| {
        bad(
            "agents",
            "join_all",
            &format!("string or error object at item[{idx}].error"),
            "missing field `error`",
        )
    })?;
    if let Some(s) = err_val.as_str_val() {
        return Ok(TineError::Host(s.to_owned()));
    }
    if err_val.is_object_val() {
        let message = req_str("agents", "join_all", err_val, "message")?;
        let code = opt_str("agents", "join_all", err_val, "code")?;
        return Ok(guest_error_to_tine_error(code.as_deref(), message));
    }
    Err(bad(
        "agents",
        "join_all",
        &format!("string or error object at item[{idx}].error"),
        &err_val.describe(),
    ))
}

/// Decodes `agents.join_any`.
pub fn decode_agents_join_any<V: ReplyJson>(
    val: &V,
    remaining_count: Option<usize>,
) -> Result<DecodedJoinAny, ReplyDecodeError> {
    let obj = req_object("agents", "join_any", val, "{ index, report } object")?;
    let index = req_usize("agents", "join_any", obj, "index")?;
    if let Some(rem) = remaining_count
        && index >= rem
    {
        return Err(bad(
            "agents",
            "join_any",
            &format!("index < {rem}"),
            &format!("index({index})"),
        ));
    }
    let rep_val = req_field("agents", "join_any", obj, "report", "Report field `report`")?;
    let report = decode_report("agents", "join_any", rep_val)?;
    Ok(DecodedJoinAny { index, report })
}

/// Decodes `judge.{ask, judge, noul, choice, score}` into [`JudgeResponse`].
pub fn decode_judge_reply<V: ReplyJson>(
    method: &str,
    val: &V,
) -> Result<JudgeResponse, ReplyDecodeError> {
    let obj = req_object(
        "judge",
        method,
        val,
        "{ answers, calibrated, backend, cached, latency_ms, metadata? } object",
    )?;
    let answers_val = req_field("judge", method, obj, "answers", "object field `answers`")?;
    let answer_entries = answers_val
        .object_entries()
        .ok_or_else(|| bad("judge", method, "object field `answers`", &answers_val.describe()))?;
    let mut answers = BTreeMap::new();
    for (key, item) in answer_entries {
        let aobj = req_object(
            "judge",
            method,
            item,
            &format!("JudgeAnswer object at answers[{key:?}]"),
        )?;
        let id = req_str("judge", method, aobj, "id")?;
        let kind = req_str("judge", method, aobj, "type")?;
        let answer = req_field("judge", method, aobj, "answer", "field `answer`")?.to_tine_json();
        let prob = req_f64("judge", method, aobj, "prob")?;
        let calibrated = req_bool("judge", method, aobj, "calibrated")?;
        answers.insert(
            key.to_owned(),
            JudgeAnswer {
                id,
                kind,
                answer,
                prob,
                calibrated,
            },
        );
    }
    Ok(JudgeResponse {
        answers,
        calibrated: req_bool("judge", method, obj, "calibrated")?,
        backend: req_str("judge", method, obj, "backend")?,
        cached: req_bool("judge", method, obj, "cached")?,
        latency_ms: req_u64("judge", method, obj, "latency_ms")?,
        metadata: opt_json_map("judge", method, obj, "metadata")?,
    })
}

/// Decodes `judge.ask` (`JudgeResponse`).
pub fn decode_judge_ask<V: ReplyJson>(val: &V) -> Result<JudgeResponse, ReplyDecodeError> {
    decode_judge_reply("ask", val)
}

/// Decodes `judge.check_command` (`CommandCheckResult`).
pub fn decode_judge_check_command<V: ReplyJson>(
    val: &V,
) -> Result<CommandCheckResult, ReplyDecodeError> {
    let obj = req_object("judge", "check_command", val, "CommandCheckResult object")?;
    let decision = req_str("judge", "check_command", obj, "decision")?;
    if !matches!(decision.as_str(), "allow" | "ask" | "block") {
        return Err(bad(
            "judge",
            "check_command",
            "decision in [\"allow\", \"ask\", \"block\"]",
            &format!("{decision:?}"),
        ));
    }
    let metadata = match obj.get_field("metadata") {
        None => None,
        Some(v) if v.is_null_val() => None,
        Some(v) => {
            let mobj = req_object("judge", "check_command", v, "object field `metadata`")?;
            Some(CommandCheckMetadata {
                prompt_injection: opt_bool("judge", "check_command", mobj, "prompt_injection")?,
                parse_error: opt_bool("judge", "check_command", mobj, "parse_error")?,
            })
        }
    };
    Ok(CommandCheckResult {
        decision,
        allowed: req_bool("judge", "check_command", obj, "allowed")?,
        fast_path: req_bool("judge", "check_command", obj, "fast_path")?,
        cached: req_bool("judge", "check_command", obj, "cached")?,
        fail_closed: opt_bool("judge", "check_command", obj, "fail_closed")?,
        latency_us: req_u64("judge", "check_command", obj, "latency_us")?,
        reason: opt_value(obj, "reason"),
        metadata,
    })
}

/// Decodes `exec.{run, bash, exec}` (`ExecResult`).
pub fn decode_exec_reply<V: ReplyJson>(
    method: &str,
    val: &V,
) -> Result<ExecResult, ReplyDecodeError> {
    let obj = req_object("exec", method, val, "ExecResult object")?;
    let fc_val = req_field(
        "exec",
        method,
        obj,
        "files_changed",
        "string array field `files_changed`",
    )?;
    Ok(ExecResult {
        job_id: req_str("exec", method, obj, "job_id")?,
        status: req_i32("exec", method, obj, "status")?,
        duration_ms: req_u64("exec", method, obj, "duration_ms")?,
        output: req_str("exec", method, obj, "output")?,
        lines: req_u64("exec", method, obj, "lines")?,
        truncated: req_bool("exec", method, obj, "truncated")?,
        out_file: opt_str("exec", method, obj, "out_file")?,
        files_changed: req_string_array("exec", method, fc_val, "files_changed")?,
    })
}

/// Decodes `exec.run` (`ExecResult`).
pub fn decode_exec_run<V: ReplyJson>(val: &V) -> Result<ExecResult, ReplyDecodeError> {
    decode_exec_reply("run", val)
}

fn decode_transcript_turn_slice<V: ReplyJson>(
    arr: &[V],
) -> Result<Vec<TranscriptTurn>, ReplyDecodeError> {
    let mut turns = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            "transcript",
            "read",
            item,
            &format!("TranscriptTurn object at [{idx}]"),
        )?;
        let id = req_str("transcript", "read", obj, "id")?;
        let role = req_str("transcript", "read", obj, "role")?;
        if !matches!(role.as_str(), "user" | "assistant" | "tool") {
            return Err(bad(
                "transcript",
                "read",
                "role in [\"user\", \"assistant\", \"tool\"]",
                &format!("{role:?}"),
            ));
        }
        let parts_val = req_field("transcript", "read", obj, "parts", "array field `parts`")?;
        let parts_arr = parts_val.as_array_val().ok_or_else(|| {
            bad(
                "transcript",
                "read",
                "array field `parts`",
                &parts_val.describe(),
            )
        })?;
        let parts = parts_arr.iter().map(ReplyJson::to_tine_json).collect();
        turns.push(TranscriptTurn { id, role, parts });
    }
    Ok(turns)
}

/// Decodes `transcript.read` (`Vec<TranscriptTurn>`) from either an array of turns
/// or a canonical JSON string encoding `[{ id, role, parts }]`.
pub fn decode_transcript_read<V: ReplyJson>(
    val: &V,
) -> Result<Vec<TranscriptTurn>, ReplyDecodeError> {
    if let Some(arr) = val.as_array_val() {
        return decode_transcript_turn_slice(arr);
    }
    if let Some(raw) = val.as_str_val() {
        let parsed = crate::json::parse(raw).map_err(|_| {
            bad(
                "transcript",
                "read",
                "array of TranscriptTurn or JSON array string",
                &val.describe(),
            )
        })?;
        let TineValue::Array(arr) = parsed else {
            return Err(bad(
                "transcript",
                "read",
                "array of TranscriptTurn or JSON array string",
                &val.describe(),
            ));
        };
        return decode_transcript_turn_slice(&arr);
    }
    Err(bad(
        "transcript",
        "read",
        "array of TranscriptTurn or JSON array string",
        &val.describe(),
    ))
}

/// Decodes `transcript.propose_edits` (`TranscriptProposeResult`), converting
/// `{ ok: false, error: ... }` into [`ReplyDecodeError::GuestError`].
pub fn decode_transcript_propose_edits<V: ReplyJson>(
    val: &V,
) -> Result<TranscriptProposeResult, ReplyDecodeError> {
    let obj = req_object(
        "transcript",
        "propose_edits",
        val,
        "{ status, sha256 } object",
    )?;
    if let Some(ok_val) = obj.get_field("ok") {
        let ok = ok_val.as_bool_val().ok_or_else(|| {
            bad(
                "transcript",
                "propose_edits",
                "bool field `ok`",
                &ok_val.describe(),
            )
        })?;
        if !ok {
            let err_val = req_field(
                "transcript",
                "propose_edits",
                obj,
                "error",
                "string or object field `error` when `ok` is false",
            )?;
            if let Some(msg) = err_val.as_str_val() {
                return Err(ReplyDecodeError::GuestError {
                    code: None,
                    message: msg.to_owned(),
                });
            }
            if err_val.is_object_val() {
                let message = req_str("transcript", "propose_edits", err_val, "message")?;
                let code = opt_str("transcript", "propose_edits", err_val, "code")?;
                return Err(ReplyDecodeError::GuestError { code, message });
            }
            return Err(bad(
                "transcript",
                "propose_edits",
                "string or { message, code? } field `error`",
                &err_val.describe(),
            ));
        }
    }
    let status = req_str("transcript", "propose_edits", obj, "status")?;
    if !matches!(status.as_str(), "adopted" | "unchanged") {
        return Err(bad(
            "transcript",
            "propose_edits",
            "status \"adopted\" or \"unchanged\"",
            &format!("{status:?}"),
        ));
    }
    let sha256 = req_str("transcript", "propose_edits", obj, "sha256")?;
    Ok(TranscriptProposeResult { status, sha256 })
}

/// Decodes `transcript.stats` (`TranscriptStats`).
pub fn decode_transcript_stats<V: ReplyJson>(
    val: &V,
) -> Result<TranscriptStats, ReplyDecodeError> {
    let obj = req_object("transcript", "stats", val, "TranscriptStats object")?;
    Ok(TranscriptStats {
        invalidated_tokens: req_u64("transcript", "stats", obj, "invalidated_tokens")?,
        preserved_prefix_tokens: req_u64("transcript", "stats", obj, "preserved_prefix_tokens")?,
        estimated_recache_microusd: req_u64(
            "transcript",
            "stats",
            obj,
            "estimated_recache_microusd",
        )?,
        stats: req_json_map("transcript", "stats", obj, "stats")?,
        formatted: req_str("transcript", "stats", obj, "formatted")?,
    })
}

/// Decodes `clock.now` (`u64`).
pub fn decode_clock_now<V: ReplyJson>(val: &V) -> Result<u64, ReplyDecodeError> {
    val.as_u64_strict()
        .ok_or_else(|| bad("clock", "now", "u64 integer", &val.describe()))
}

/// Decodes `rand.u64` (`u64` integer or decimal `u64` string).
pub fn decode_rand_u64<V: ReplyJson>(val: &V) -> Result<u64, ReplyDecodeError> {
    parse_strict_u64_or_digits("rand", "u64", val)
}

/// Decodes `rand.range` (`u64` integer or decimal `u64` string, optionally enforcing `[low, high)`).
pub fn decode_rand_range<V: ReplyJson>(
    val: &V,
    bounds: Option<(u64, u64)>,
) -> Result<u64, ReplyDecodeError> {
    let u = parse_strict_u64_or_digits("rand", "range", val)?;
    if let Some((low, high)) = bounds
        && (u < low || u >= high)
    {
        return Err(bad(
            "rand",
            "range",
            &format!("u64 in [{low}, {high})"),
            &u.to_string(),
        ));
    }
    Ok(u)
}

/// Decodes `vc.repo`.
pub fn decode_vc_repo<V: ReplyJson>(val: &V) -> Result<DecodedVcRepo, ReplyDecodeError> {
    let obj = req_object("vc", "repo", val, "{ writable } object")?;
    Ok(DecodedVcRepo {
        repo: opt_str("vc", "repo", obj, "repo")?,
        writable: req_bool("vc", "repo", obj, "writable")?,
    })
}

/// Decodes `vc.at`.
pub fn decode_vc_at<V: ReplyJson>(val: &V) -> Result<DecodedVcAt, ReplyDecodeError> {
    let obj = req_object("vc", "at", val, "{ writable, rev? } object")?;
    Ok(DecodedVcAt {
        rev: opt_str("vc", "at", obj, "rev")?,
        writable: req_bool("vc", "at", obj, "writable")?,
    })
}

/// Decodes `vc.subdir`.
pub fn decode_vc_subdir<V: ReplyJson>(val: &V) -> Result<DecodedVcSubdir, ReplyDecodeError> {
    let obj = req_object("vc", "subdir", val, "{ writable, root? } object")?;
    Ok(DecodedVcSubdir {
        root: opt_str("vc", "subdir", obj, "root")?,
        writable: req_bool("vc", "subdir", obj, "writable")?,
    })
}

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `bytes` as standard RFC 4648 base64 (`=`-padded).
pub fn encode_base64(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(BASE64_ALPHABET[usize::from(b0 >> 2)] as char);
        out.push(BASE64_ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))] as char);
        if chunk.len() > 1 {
            out.push(BASE64_ALPHABET[usize::from(((b1 & 0x0f) << 2) | (b2 >> 6))] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(BASE64_ALPHABET[usize::from(b2 & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[inline]
fn decode_base64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decodes standard RFC 4648 `=`-padded base64 strictly, rejecting non-canonical pad bits.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let raw = input.as_bytes();
    if !raw.len().is_multiple_of(4) {
        return Err("base64 length must be a multiple of 4".to_string());
    }
    let chunks = raw.len() / 4;
    let mut out = Vec::with_capacity(chunks * 3);
    let (quads, _) = raw.as_chunks::<4>();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = idx + 1 == chunks;
        let d0 = decode_base64_sextet(quad[0])
            .ok_or_else(|| "invalid character in base64 data".to_string())?;
        let d1 = decode_base64_sextet(quad[1])
            .ok_or_else(|| "invalid character in base64 data".to_string())?;
        match (quad[2], quad[3]) {
            (b'=', b'=') if is_last => {
                if (d1 & 0x0f) != 0 {
                    return Err("non-canonical trailing bits before `==` padding".to_string());
                }
                out.push((d0 << 2) | (d1 >> 4));
            }
            (c2, b'=') if is_last && c2 != b'=' => {
                let d2 = decode_base64_sextet(c2)
                    .ok_or_else(|| "invalid character in base64 data".to_string())?;
                if (d2 & 0x03) != 0 {
                    return Err("non-canonical trailing bits before `=` padding".to_string());
                }
                out.push((d0 << 2) | (d1 >> 4));
                out.push((d1 << 4) | (d2 >> 2));
            }
            (c2, c3) if c2 != b'=' && c3 != b'=' => {
                let d2 = decode_base64_sextet(c2)
                    .ok_or_else(|| "invalid character in base64 data".to_string())?;
                let d3 = decode_base64_sextet(c3)
                    .ok_or_else(|| "invalid character in base64 data".to_string())?;
                out.push((d0 << 2) | (d1 >> 4));
                out.push((d1 << 4) | (d2 >> 2));
                out.push((d2 << 6) | d3);
            }
            _ => return Err("misplaced or invalid `=` padding in base64".to_string()),
        }
    }
    Ok(out)
}

/// Decodes `vc.read` from a byte array, `{ bytes, object_id? }`, `{ bytes_b64, object_id? }`,
/// or `{ bytes_in_payload: true, object_id? }`.
pub fn decode_vc_read<V: ReplyJson>(val: &V) -> Result<DecodedVcRead, ReplyDecodeError> {
    if val.as_array_val().is_some() {
        let bytes = decode_byte_array("vc", "read", val, "byte array")?;
        return Ok(DecodedVcRead::Bytes(bytes));
    }
    if val.is_object_val() {
        let object_id = opt_str("vc", "read", val, "object_id")?;
        let has_bytes = val.get_field("bytes").is_some_and(|v| !v.is_null_val());
        let has_bytes_b64 = val.get_field("bytes_b64").is_some_and(|v| !v.is_null_val());
        if let Some(bip_val) = val.get_field("bytes_in_payload") {
            let bip = bip_val.as_bool_val().ok_or_else(|| {
                bad(
                    "vc",
                    "read",
                    "bool field `bytes_in_payload`",
                    &bip_val.describe(),
                )
            })?;
            if bip {
                if has_bytes || has_bytes_b64 {
                    return Err(bad(
                        "vc",
                        "read",
                        "absent or null `bytes`/`bytes_b64` when `bytes_in_payload` is true",
                        &val.describe(),
                    ));
                }
                return Ok(DecodedVcRead::PayloadRef { object_id });
            }
        }
        if has_bytes && has_bytes_b64 {
            return Err(bad(
                "vc",
                "read",
                "either `bytes` or `bytes_b64`, not both",
                &val.describe(),
            ));
        }
        if let Some(b64_val) = val.get_field("bytes_b64").filter(|v| !v.is_null_val()) {
            let b64_str = b64_val.as_str_val().ok_or_else(|| {
                bad(
                    "vc",
                    "read",
                    "base64 string field `bytes_b64`",
                    &b64_val.describe(),
                )
            })?;
            let bytes = decode_base64(b64_str).map_err(|msg| {
                bad(
                    "vc",
                    "read",
                    &format!("valid base64 (`{msg}`)"),
                    &b64_val.describe(),
                )
            })?;
            return Ok(DecodedVcRead::Bytes(bytes));
        }
        let bytes_val = req_field(
            "vc",
            "read",
            val,
            "bytes",
            "byte array or `{ bytes: [u8] }` or `{ bytes_b64: string }` or `{ bytes_in_payload: true }`",
        )?;
        let bytes = decode_byte_array("vc", "read", bytes_val, "`bytes` array")?;
        return Ok(DecodedVcRead::Bytes(bytes));
    }
    Err(bad(
        "vc",
        "read",
        "byte array or `{ bytes: [u8] }` or `{ bytes_b64: string }` or `{ bytes_in_payload: true }`",
        &val.describe(),
    ))
}

/// Decodes `vc.read` strictly expecting inline bytes (for `tine_std::cx` / `ReplayHost`).
pub fn decode_vc_read_bytes<V: ReplyJson>(val: &V) -> Result<Vec<u8>, ReplyDecodeError> {
    match decode_vc_read(val)? {
        DecodedVcRead::Bytes(bytes) => Ok(bytes),
        DecodedVcRead::PayloadRef { .. } => Err(bad(
            "vc",
            "read",
            "inline byte array (not `bytes_in_payload` reference without payload)",
            &val.describe(),
        )),
    }
}

/// Decodes `vc.list` (`Vec<VcDirEntry>`).
pub fn decode_vc_list<V: ReplyJson>(val: &V) -> Result<Vec<VcDirEntry>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad("vc", "list", "array of VcDirEntry objects", &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            "vc",
            "list",
            item,
            &format!("VcDirEntry object at [{idx}]"),
        )?;
        out.push(VcDirEntry {
            name: req_str("vc", "list", obj, "name")?,
            kind: req_str("vc", "list", obj, "kind")?,
            size: req_u64("vc", "list", obj, "size")?,
        });
    }
    Ok(out)
}

/// Decodes `vc.stat` (`VcMetadata`).
pub fn decode_vc_stat<V: ReplyJson>(val: &V) -> Result<VcMetadata, ReplyDecodeError> {
    let obj = req_object("vc", "stat", val, "VcMetadata object")?;
    Ok(VcMetadata {
        kind: req_str("vc", "stat", obj, "kind")?,
        size: req_u64("vc", "stat", obj, "size")?,
        executable: req_bool("vc", "stat", obj, "executable")?,
    })
}

/// Decodes `vc.diff` (`String`).
pub fn decode_vc_diff<V: ReplyJson>(val: &V) -> Result<String, ReplyDecodeError> {
    val.as_str_val()
        .map(str::to_owned)
        .ok_or_else(|| bad("vc", "diff", "string", &val.describe()))
}

/// Decodes `vc.search` (`Vec<SearchHit>`).
pub fn decode_vc_search<V: ReplyJson>(val: &V) -> Result<Vec<SearchHit>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad("vc", "search", "array of SearchHit objects", &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            "vc",
            "search",
            item,
            &format!("SearchHit object at [{idx}]"),
        )?;
        out.push(SearchHit {
            path: req_str("vc", "search", obj, "path")?,
            line_no: req_u32("vc", "search", obj, "line_no")?,
            text: req_str("vc", "search", obj, "text")?,
        });
    }
    Ok(out)
}

/// Decodes `vc.log` (`Vec<LogEntry>`).
pub fn decode_vc_log<V: ReplyJson>(val: &V) -> Result<Vec<LogEntry>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad("vc", "log", "array of LogEntry objects", &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object("vc", "log", item, &format!("LogEntry object at [{idx}]"))?;
        out.push(LogEntry {
            seq: req_u64("vc", "log", obj, "seq")?,
            rev: req_str("vc", "log", obj, "rev")?,
            by: req_str("vc", "log", obj, "by")?,
            desc: req_str("vc", "log", obj, "desc")?,
            ts: req_u64("vc", "log", obj, "ts")?,
        });
    }
    Ok(out)
}

/// Decodes `vc.blame` (`Vec<BlameLine>`).
pub fn decode_vc_blame<V: ReplyJson>(val: &V) -> Result<Vec<BlameLine>, ReplyDecodeError> {
    let arr = val
        .as_array_val()
        .ok_or_else(|| bad("vc", "blame", "array of BlameLine objects", &val.describe()))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            "vc",
            "blame",
            item,
            &format!("BlameLine object at [{idx}]"),
        )?;
        out.push(BlameLine {
            line_no: req_u32("vc", "blame", obj, "line_no")?,
            main_seq: req_u64("vc", "blame", obj, "main_seq")?,
            rev: req_str("vc", "blame", obj, "rev")?,
            by: req_str("vc", "blame", obj, "by")?,
        });
    }
    Ok(out)
}

/// Decodes `vc.findings` (`Vec<Diagnostic>`).
pub fn decode_vc_findings<V: ReplyJson>(val: &V) -> Result<Vec<Diagnostic>, ReplyDecodeError> {
    let arr = val.as_array_val().ok_or_else(|| {
        bad(
            "vc",
            "findings",
            "array of Diagnostic objects",
            &val.describe(),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = req_object(
            "vc",
            "findings",
            item,
            &format!("Diagnostic object at [{idx}]"),
        )?;
        out.push(Diagnostic {
            path: req_str("vc", "findings", obj, "path")?,
            start_line: req_u32("vc", "findings", obj, "start_line")?,
            end_line: req_u32("vc", "findings", obj, "end_line")?,
            severity: req_str("vc", "findings", obj, "severity")?,
            rule_id: req_str("vc", "findings", obj, "rule_id")?,
            message: req_str("vc", "findings", obj, "message")?,
        });
    }
    Ok(out)
}

/// Decodes `vc.status` (`ChangeStatus`).
pub fn decode_vc_status<V: ReplyJson>(val: &V) -> Result<ChangeStatus, ReplyDecodeError> {
    let obj = req_object("vc", "status", val, "ChangeStatus object")?;
    let status = req_str("vc", "status", obj, "status")?;
    let rev_id = req_str("vc", "status", obj, "rev_id")?;
    let conflicts_val = req_field(
        "vc",
        "status",
        obj,
        "conflicts",
        "array field `conflicts`",
    )?;
    let conflicts = req_string_array("vc", "status", conflicts_val, "conflicts")?;
    Ok(ChangeStatus {
        status,
        rev_id,
        conflicts,
    })
}

/// Decodes `vc.commit` (`RevisionRef`).
pub fn decode_vc_commit<V: ReplyJson>(val: &V) -> Result<RevisionRef, ReplyDecodeError> {
    let obj = req_object("vc", "commit", val, "RevisionRef object")?;
    Ok(RevisionRef {
        change_id: req_str("vc", "commit", obj, "change_id")?,
        rev_id: req_str("vc", "commit", obj, "rev_id")?,
    })
}

/// Decodes `vc.check` (`CheckRun`).
pub fn decode_vc_check<V: ReplyJson>(val: &V) -> Result<CheckRun, ReplyDecodeError> {
    let obj = req_object("vc", "check", val, "CheckRun object")?;
    let passed = req_bool("vc", "check", obj, "passed")?;
    let ids_val = req_field(
        "vc",
        "check",
        obj,
        "action_result_ids",
        "array field `action_result_ids`",
    )?;
    let action_result_ids = req_string_array("vc", "check", ids_val, "action_result_ids")?;
    Ok(CheckRun {
        passed,
        action_result_ids,
    })
}

/// Decodes `vc.submit` (`SubmitStatus`).
pub fn decode_vc_submit<V: ReplyJson>(val: &V) -> Result<SubmitStatus, ReplyDecodeError> {
    let obj = req_object("vc", "submit", val, "SubmitStatus object")?;
    Ok(SubmitStatus {
        state: req_str("vc", "submit", obj, "state")?,
        main_seq: req_opt_u64("vc", "submit", obj, "main_seq")?,
    })
}

/// Validates an inner `value` payload against `(capability, method)` without constructing
/// a host-specific runtime representation.
pub fn validate_reply_value<V: ReplyJson>(
    cap: &str,
    method: &str,
    val: &V,
    opts: ReplyValidateOpts,
) -> Result<(), ReplyDecodeError> {
    match (cap, method) {
        ("repo" | "work", "glob") => {
            decode_dir_glob(cap, val)?;
        }
        ("repo" | "work", "read_to_string") => {
            decode_dir_read_to_string(cap, val)?;
        }
        ("repo" | "work", "read") => {
            decode_dir_read(cap, val)?;
        }
        ("repo" | "work", "metadata") => {
            decode_dir_metadata(cap, val)?;
        }
        ("repo" | "work", "exists") => {
            decode_dir_exists(cap, val)?;
        }
        ("repo" | "work", "read_dir") => {
            decode_dir_read_dir(cap, val)?;
        }
        ("repo" | "work", "file") => {
            decode_dir_file(cap, val)?;
        }
        ("repo" | "work", "subdir") => {
            decode_dir_subdir(cap, val)?;
        }
        ("repo" | "work", "write" | "write_bytes" | "create_dir_all" | "remove_file" | "rename") => {
            decode_unit(cap, method, val)?;
        }
        ("agents", "spawn") => {
            decode_agents_spawn(val)?;
        }
        ("agents", "send") => {
            decode_unit("agents", "send", val)?;
        }
        ("agents", "wait") => {
            decode_agents_wait(val)?;
        }
        ("agents", "join_all") => {
            decode_agents_join_all(val, opts.expected_count)?;
        }
        ("agents", "join_any") => {
            decode_agents_join_any(val, opts.remaining_count)?;
        }
        ("judge", method @ ("ask" | "judge" | "noul" | "choice" | "score")) => {
            decode_judge_reply(method, val)?;
        }
        ("judge", "check_command") => {
            decode_judge_check_command(val)?;
        }
        ("exec", method @ ("run" | "bash" | "exec")) => {
            decode_exec_reply(method, val)?;
        }
        ("transcript", "read") => {
            decode_transcript_read(val)?;
        }
        ("transcript", "propose_edits") => {
            decode_transcript_propose_edits(val)?;
        }
        ("transcript", "stats") => {
            decode_transcript_stats(val)?;
        }
        ("clock", "now") => {
            decode_clock_now(val)?;
        }
        ("rand", "u64") => {
            decode_rand_u64(val)?;
        }
        ("rand", "range") => {
            decode_rand_range(val, opts.rand_range_bounds)?;
        }
        ("vc", "repo") => {
            decode_vc_repo(val)?;
        }
        ("vc", "at") => {
            decode_vc_at(val)?;
        }
        ("vc", "subdir") => {
            decode_vc_subdir(val)?;
        }
        ("vc", "read") => {
            decode_vc_read(val)?;
        }
        ("vc", "list") => {
            decode_vc_list(val)?;
        }
        ("vc", "stat") => {
            decode_vc_stat(val)?;
        }
        ("vc", "diff") => {
            decode_vc_diff(val)?;
        }
        ("vc", "search") => {
            decode_vc_search(val)?;
        }
        ("vc", "log") => {
            decode_vc_log(val)?;
        }
        ("vc", "blame") => {
            decode_vc_blame(val)?;
        }
        ("vc", "findings") => {
            decode_vc_findings(val)?;
        }
        ("vc", "status") => {
            decode_vc_status(val)?;
        }
        ("vc", "commit") => {
            decode_vc_commit(val)?;
        }
        ("vc", "check") => {
            decode_vc_check(val)?;
        }
        ("vc", "submit") => {
            decode_vc_submit(val)?;
        }
        _ => {
            return Err(bad(
                cap,
                method,
                "known capability.method",
                &format!("unknown method `{cap}.{method}`"),
            ));
        }
    }
    Ok(())
}

/// Validates BOTH the outer `{ ok, value?, error? }` reply envelope AND the inner typed payload
/// for `(cap, method)` in one call.
pub fn validate_host_reply<'a, V: ReplyJson>(
    cap: &str,
    method: &str,
    reply: &'a V,
    has_raw_payload: bool,
    opts: ReplyValidateOpts,
) -> Result<ParsedHostReply<'a, V>, ReplyDecodeError> {
    let parsed = parse_host_reply(cap, method, reply, has_raw_payload)?;
    if let ParsedHostReply::Value(val) = parsed {
        validate_reply_value(cap, method, val, opts)?;
    }
    Ok(parsed)
}

/// Converts a `serde_json::Value` map directly into `tine_std::json::Value` (helper for callers
/// bridging wire JSON into `HostCallLog`).
pub fn serde_to_tine_value(v: serde_json::Value) -> TineValue {
    TineValue::from_serde_json(v)
}

/// Converts a `tine_std::json::Value` map into `serde_json::Value`.
pub fn tine_to_serde_value(v: &TineValue) -> serde_json::Value {
    v.to_serde_json()
}

/// Builds a canonical `BTreeMap` JSON object from key/value pairs (convenience helper for tests).
pub fn json_obj(entries: impl IntoIterator<Item = (&'static str, TineValue)>) -> TineValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    TineValue::Object(map)
}

/// Static wire protocol descriptor for a single `(capability, method)` host call,
/// consumed by `tine_ifgen` when generating `docs/wire-protocol.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WireMethodSpec {
    pub capability: &'static str,
    pub method: &'static str,
    pub args_shape: &'static str,
    pub ok_value_shape: &'static str,
    pub error_codes: &'static [&'static str],
}

const LOCAL_RO_ERRORS: &[&str] = &["PermissionDenied", "NotFound", "InvalidInput", "Io"];
const LOCAL_RW_ERRORS: &[&str] = &["PermissionDenied", "NotFound", "InvalidInput", "Io"];
const REPO_WRITE_ERRORS: &[&str] = &["PermissionDenied"];
const AGENTS_ERRORS: &[&str] = &[
    "not_found",
    "acl_denied",
    "grant_denied",
    "size_limit_exceeded",
    "brain_unreachable",
];
const AGENTS_JOIN_ANY_ERRORS: &[&str] = &[
    "InvalidInput",
    "not_found",
    "acl_denied",
    "grant_denied",
    "brain_unreachable",
];
const JUDGE_ERRORS: &[&str] = &[
    "acl_denied",
    "grant_denied",
    "size_limit_exceeded",
    "brain_unreachable",
];
const EXEC_ERRORS: &[&str] = &[
    "PermissionDenied",
    "acl_denied",
    "grant_denied",
    "size_limit_exceeded",
    "brain_unreachable",
];
const TRANSCRIPT_ERRORS: &[&str] = &[
    "not_found",
    "acl_denied",
    "grant_denied",
    "cas_mismatch",
    "brain_unreachable",
];
const CLOCK_ERRORS: &[&str] = &["PermissionDenied"];
const RAND_U64_ERRORS: &[&str] = &["PermissionDenied"];
const RAND_RANGE_ERRORS: &[&str] = &["PermissionDenied", "InvalidInput"];
const VC_READ_ERRORS: &[&str] = &[
    "not_found",
    "purged",
    "acl_denied",
    "grant_denied",
    "size_limit_exceeded",
    "brain_unreachable",
];
const VC_BASE_ERRORS: &[&str] = &[
    "not_found",
    "acl_denied",
    "grant_denied",
    "brain_unreachable",
];
const VC_AT_ERRORS: &[&str] = &[
    "not_found",
    "acl_denied",
    "grant_denied",
    "ambiguous_prefix",
    "brain_unreachable",
];
const VC_COMMIT_ERRORS: &[&str] = &[
    "PermissionDenied",
    "not_found",
    "acl_denied",
    "grant_denied",
    "cas_mismatch",
    "size_limit_exceeded",
    "brain_unreachable",
];
const VC_CHECK_ERRORS: &[&str] = &[
    "not_found",
    "acl_denied",
    "grant_denied",
    "check_failed",
    "brain_unreachable",
];
const VC_SUBMIT_ERRORS: &[&str] = &[
    "PermissionDenied",
    "not_found",
    "acl_denied",
    "grant_denied",
    "cas_mismatch",
    "check_failed",
    "owners_approval_missing",
    "waiting_on_parent",
    "brain_unreachable",
];

/// Complete static table of all 61 `(capability, method)` wire endpoints matching `tine_std::cx`.
pub const WIRE_METHOD_SPECS: &[WireMethodSpec] = &[
    // repo (read-only Dir + FileCap)
    WireMethodSpec {
        capability: "repo",
        method: "glob",
        args_shape: "{ root: string, pattern: string }",
        ok_value_shape: "[string]",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "read_to_string",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "string",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "read",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "[u8]",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "metadata",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "{ is_file: bool, is_dir: bool, len: u64 }",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "exists",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "bool",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "read_dir",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "[{ name: string, path: string, is_file: bool, is_dir: bool }]",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "file",
        args_shape: "{ root: string, path: string, writable: bool }",
        ok_value_shape: "{ path: string, writable: bool }",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "subdir",
        args_shape: "{ root: string, path: string, writable: bool }",
        ok_value_shape: "{ root: string, writable: bool }",
        error_codes: LOCAL_RO_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "write",
        args_shape: "{ root: string, path: string, contents: string }",
        ok_value_shape: "null",
        error_codes: REPO_WRITE_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "write_bytes",
        args_shape: "{ root: string, path: string, bytes: [u8] }",
        ok_value_shape: "null",
        error_codes: REPO_WRITE_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "create_dir_all",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "null",
        error_codes: REPO_WRITE_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "remove_file",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "null",
        error_codes: REPO_WRITE_ERRORS,
    },
    WireMethodSpec {
        capability: "repo",
        method: "rename",
        args_shape: "{ root: string, from: string, to: string }",
        ok_value_shape: "null",
        error_codes: REPO_WRITE_ERRORS,
    },
    // work (read-write Dir + FileCap)
    WireMethodSpec {
        capability: "work",
        method: "glob",
        args_shape: "{ root: string, pattern: string }",
        ok_value_shape: "[string]",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "read_to_string",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "string",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "read",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "[u8]",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "metadata",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "{ is_file: bool, is_dir: bool, len: u64 }",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "exists",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "bool",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "read_dir",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "[{ name: string, path: string, is_file: bool, is_dir: bool }]",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "file",
        args_shape: "{ root: string, path: string, writable: bool }",
        ok_value_shape: "{ path: string, writable: bool }",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "subdir",
        args_shape: "{ root: string, path: string, writable: bool }",
        ok_value_shape: "{ root: string, writable: bool }",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "write",
        args_shape: "{ root: string, path: string, contents: string }",
        ok_value_shape: "null",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "write_bytes",
        args_shape: "{ root: string, path: string, bytes: [u8] }",
        ok_value_shape: "null",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "create_dir_all",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "null",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "remove_file",
        args_shape: "{ root: string, path: string }",
        ok_value_shape: "null",
        error_codes: LOCAL_RW_ERRORS,
    },
    WireMethodSpec {
        capability: "work",
        method: "rename",
        args_shape: "{ root: string, from: string, to: string }",
        ok_value_shape: "null",
        error_codes: LOCAL_RW_ERRORS,
    },
    // agents
    WireMethodSpec {
        capability: "agents",
        method: "spawn",
        args_shape: "{ prompt: string, budget_microusd?: u64, profile?: string, grants: [Grant] }",
        ok_value_shape: "{ id: string }",
        error_codes: AGENTS_ERRORS,
    },
    WireMethodSpec {
        capability: "agents",
        method: "send",
        args_shape: "{ id: string, message: string }",
        ok_value_shape: "null",
        error_codes: AGENTS_ERRORS,
    },
    WireMethodSpec {
        capability: "agents",
        method: "wait",
        args_shape: "{ id: string }",
        ok_value_shape: "Report { found: bool, summary: string, text: string, status: string, ok: bool, data: json }",
        error_codes: AGENTS_ERRORS,
    },
    WireMethodSpec {
        capability: "agents",
        method: "join_all",
        args_shape: "{ ids: [string] }",
        ok_value_shape: "[{ ok: true, report: Report } | { ok: false, error: string | { code?: string, message: string } } | Report] (len == ids.len())",
        error_codes: AGENTS_ERRORS,
    },
    WireMethodSpec {
        capability: "agents",
        method: "join_any",
        args_shape: "{ ids: [string] }",
        ok_value_shape: "{ index: usize, report: Report }",
        error_codes: AGENTS_JOIN_ANY_ERRORS,
    },
    // judge
    WireMethodSpec {
        capability: "judge",
        method: "ask",
        args_shape: "{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }",
        ok_value_shape: "JudgeResponse",
        error_codes: JUDGE_ERRORS,
    },
    WireMethodSpec {
        capability: "judge",
        method: "judge",
        args_shape: "{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }",
        ok_value_shape: "JudgeResponse",
        error_codes: JUDGE_ERRORS,
    },
    WireMethodSpec {
        capability: "judge",
        method: "noul",
        args_shape: "{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }",
        ok_value_shape: "JudgeResponse",
        error_codes: JUDGE_ERRORS,
    },
    WireMethodSpec {
        capability: "judge",
        method: "choice",
        args_shape: "{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }",
        ok_value_shape: "JudgeResponse",
        error_codes: JUDGE_ERRORS,
    },
    WireMethodSpec {
        capability: "judge",
        method: "score",
        args_shape: "{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }",
        ok_value_shape: "JudgeResponse",
        error_codes: JUDGE_ERRORS,
    },
    WireMethodSpec {
        capability: "judge",
        method: "check_command",
        args_shape: "{ command: string }",
        ok_value_shape: "CommandCheckResult",
        error_codes: JUDGE_ERRORS,
    },
    // exec
    WireMethodSpec {
        capability: "exec",
        method: "run",
        args_shape: "{ command: string, opts?: ExecOpts }",
        ok_value_shape: "ExecResult",
        error_codes: EXEC_ERRORS,
    },
    WireMethodSpec {
        capability: "exec",
        method: "bash",
        args_shape: "{ command: string, opts?: ExecOpts }",
        ok_value_shape: "ExecResult",
        error_codes: EXEC_ERRORS,
    },
    WireMethodSpec {
        capability: "exec",
        method: "exec",
        args_shape: "{ command: string, opts?: ExecOpts }",
        ok_value_shape: "ExecResult",
        error_codes: EXEC_ERRORS,
    },
    // transcript
    WireMethodSpec {
        capability: "transcript",
        method: "read",
        args_shape: "{}",
        ok_value_shape: "[TranscriptTurn] | string",
        error_codes: TRANSCRIPT_ERRORS,
    },
    WireMethodSpec {
        capability: "transcript",
        method: "propose_edits",
        args_shape: "{ arg: [TranscriptTurn] }",
        ok_value_shape: "{ status: string, sha256: string }",
        error_codes: TRANSCRIPT_ERRORS,
    },
    WireMethodSpec {
        capability: "transcript",
        method: "stats",
        args_shape: "{}",
        ok_value_shape: "TranscriptStats",
        error_codes: TRANSCRIPT_ERRORS,
    },
    // clock
    WireMethodSpec {
        capability: "clock",
        method: "now",
        args_shape: "{}",
        ok_value_shape: "u64",
        error_codes: CLOCK_ERRORS,
    },
    // rand
    WireMethodSpec {
        capability: "rand",
        method: "u64",
        args_shape: "{}",
        ok_value_shape: "u64 | string(u64)",
        error_codes: RAND_U64_ERRORS,
    },
    WireMethodSpec {
        capability: "rand",
        method: "range",
        args_shape: "{ low: string(u64) | u64, high: string(u64) | u64 }",
        ok_value_shape: "u64 | string(u64)",
        error_codes: RAND_RANGE_ERRORS,
    },
    // vc
    WireMethodSpec {
        capability: "vc",
        method: "repo",
        args_shape: "{ repo: string }",
        ok_value_shape: "{ writable: bool, repo?: string }",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "at",
        args_shape: "{ repo: string, rev: string, writable: bool }",
        ok_value_shape: "{ writable: bool, rev?: string }",
        error_codes: VC_AT_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "subdir",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, path: string }",
        ok_value_shape: "{ writable: bool, root?: string }",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "read",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, path: string }",
        ok_value_shape: "[u8] | { bytes: [u8], object_id?: string } | { bytes_in_payload: true, object_id?: string } (+ RawPayload)",
        error_codes: VC_READ_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "list",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, path: string }",
        ok_value_shape: "[{ name: string, kind: string, size: u64 }]",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "stat",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, path: string }",
        ok_value_shape: "{ kind: string, size: u64, executable: bool }",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "diff",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, a: string, b: string }",
        ok_value_shape: "string",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "search",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, regex: string, paths: [string] | null }",
        ok_value_shape: "[{ path: string, line_no: u32, text: string }]",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "log",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, path: string | null, limit: u32 }",
        ok_value_shape: "[{ seq: u64, rev: string, by: string, desc: string, ts: u64 }]",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "blame",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, path: string }",
        ok_value_shape: "[{ line_no: u32, main_seq: u64, rev: string, by: string }]",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "findings",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, change_id: string }",
        ok_value_shape: "[{ path: string, start_line: u32, end_line: u32, severity: string, rule_id: string, message: string }]",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "status",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, change_id: string }",
        ok_value_shape: "{ status: string, rev_id: string, conflicts: [string] }",
        error_codes: VC_BASE_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "commit",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, base_rev: string, change_id: string, expected_change_rev: string, edits: [{ path: string, content: [u8] | null } | { path: string, content_offset: usize, content_len: usize }], description: string } (+ optional RawPayload)",
        ok_value_shape: "{ change_id: string, rev_id: string }",
        error_codes: VC_COMMIT_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "check",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, change_id: string, affected: bool }",
        ok_value_shape: "{ passed: bool, action_result_ids: [string] }",
        error_codes: VC_CHECK_ERRORS,
    },
    WireMethodSpec {
        capability: "vc",
        method: "submit",
        args_shape: "{ repo: string, rev: string, root: string, writable: bool, change_id: string, expected_rev: string, stack: bool }",
        ok_value_shape: "{ state: string, main_seq: u64 | null }",
        error_codes: VC_SUBMIT_ERRORS,
    },
];

/// Looks up the static [`WireMethodSpec`] for `(capability, method)`.
pub fn find_wire_method_spec(capability: &str, method: &str) -> Option<&'static WireMethodSpec> {
    WIRE_METHOD_SPECS
        .iter()
        .find(|s| s.capability == capability && s.method == method)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::Cx;
    use crate::host::{HostBackend, HostRequest, block_on};
    use serde_json::json;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct MockBackend {
        responses: Mutex<VecDeque<crate::Result<TineValue>>>,
    }

    impl MockBackend {
        fn new(items: Vec<crate::Result<TineValue>>) -> Self {
            Self {
                responses: Mutex::new(items.into()),
            }
        }
    }

    impl HostBackend for MockBackend {
        fn call(&self, _req: HostRequest) -> crate::Result<TineValue> {
            self.responses
                .lock()
                .expect("mock lock")
                .pop_front()
                .expect("mock exhausted")
        }
    }

    #[test]
    fn wire_method_specs_covers_all_61_endpoints_uniquely() {
        assert_eq!(WIRE_METHOD_SPECS.len(), 61);
        let mut seen = std::collections::BTreeSet::new();
        for spec in WIRE_METHOD_SPECS {
            assert!(
                seen.insert((spec.capability, spec.method)),
                "duplicate spec: {}.{}",
                spec.capability,
                spec.method
            );
            assert!(!spec.args_shape.is_empty());
            assert!(!spec.ok_value_shape.is_empty());
            assert!(!spec.error_codes.is_empty());
            assert_eq!(
                find_wire_method_spec(spec.capability, spec.method),
                Some(spec)
            );
        }
        assert!(find_wire_method_spec("unknown", "nope").is_none());
    }

    #[test]
    fn parse_host_reply_envelope_strict_validation() {
        // 1. Valid ok: true with value (including explicit null for unit calls)
        let send_ok = json!({ "ok": true, "value": null });
        assert!(matches!(
            parse_host_reply("agents", "send", &send_ok, false),
            Ok(ParsedHostReply::Value(v)) if v.is_null()
        ));
        let send_ok_tine = serde_to_tine_value(send_ok);
        assert!(matches!(
            parse_host_reply("agents", "send", &send_ok_tine, false),
            Ok(ParsedHostReply::Value(v)) if v.is_null()
        ));

        // 2. Missing value when ok: true -> BadReply
        let missing_val = json!({ "ok": true });
        let err = parse_host_reply("agents", "send", &missing_val, false).unwrap_err();
        assert!(matches!(err, ReplyDecodeError::BadReply(ref m) if m.starts_with("agents.send: expected")));

        // 3. Non-null error when ok: true -> BadReply
        let extra_err = json!({ "ok": true, "value": null, "error": "weird" });
        assert!(parse_host_reply("agents", "send", &extra_err, false)
            .unwrap_err()
            .is_bad_reply());

        // 4. Non-empty raw payload on non-vc.read -> BadReply
        assert!(parse_host_reply("agents", "send", &json!({ "ok": true, "value": null }), true)
            .unwrap_err()
            .is_bad_reply());

        // 5. vc.read binary raw payload contract (empty 0-byte file and non-empty with object_id)
        let empty_raw = json!({ "ok": true, "value": { "bytes_in_payload": true } });
        assert_eq!(
            parse_host_reply("vc", "read", &empty_raw, false).unwrap(),
            ParsedHostReply::VcReadRawPayload { object_id: None }
        );
        let oid_raw = json!({
            "ok": true,
            "value": { "bytes_in_payload": true, "object_id": "blake3:abc" }
        });
        assert_eq!(
            parse_host_reply("vc", "read", &oid_raw, true).unwrap(),
            ParsedHostReply::VcReadRawPayload {
                object_id: Some("blake3:abc".to_string())
            }
        );
        // Top-level bytes_in_payload: true allowed only when raw payload is supplied
        let top_bip = json!({ "ok": true, "bytes_in_payload": true });
        assert_eq!(
            parse_host_reply("vc", "read", &top_bip, true).unwrap(),
            ParsedHostReply::VcReadRawPayload { object_id: None }
        );
        assert!(parse_host_reply("vc", "read", &top_bip, false)
            .unwrap_err()
            .is_bad_reply());
        // Missing value + raw payload WITHOUT bytes_in_payload: true -> BadReply
        assert!(parse_host_reply("vc", "read", &json!({ "ok": true }), true)
            .unwrap_err()
            .is_bad_reply());

        // 6. ok: false envelope validation
        let guest_with_code = json!({
            "ok": false,
            "error": { "code": "not_found", "message": "missing file" }
        });
        assert_eq!(
            parse_host_reply("vc", "read", &guest_with_code, false).unwrap_err(),
            ReplyDecodeError::GuestError {
                code: Some("not_found".to_string()),
                message: "missing file".to_string(),
            }
        );
        let guest_no_code = json!({
            "ok": false,
            "value": null,
            "error": { "code": null, "message": "generic failure" }
        });
        assert_eq!(
            parse_host_reply("exec", "run", &guest_no_code, false).unwrap_err(),
            ReplyDecodeError::GuestError {
                code: None,
                message: "generic failure".to_string(),
            }
        );

        // Malformed ok: false replies -> BadReply (NEVER fail-open GuestError)
        for bad_err_reply in [
            json!({ "ok": false }),
            json!({ "ok": false, "error": null }),
            json!({ "ok": false, "error": "string error" }),
            json!({ "ok": false, "error": { "code": "not_found" } }),
            json!({ "ok": false, "error": { "code": 42, "message": "x" } }),
            json!({ "ok": false, "error": { "message": 123 } }),
            json!({ "ok": false, "value": 1, "error": { "message": "x" } }),
            json!({ "ok": "true", "value": 1 }),
            json!(["not", "an", "object"]),
        ] {
            assert!(
                parse_host_reply("vc", "repo", &bad_err_reply, false)
                    .unwrap_err()
                    .is_bad_reply(),
                "expected BadReply for {bad_err_reply}"
            );
        }
    }

    #[test]
    fn zero_fail_open_defaults_and_strict_integer_ranges() {
        // VcRepo / VcAt / VcSubdir must require boolean `writable` (never default to true)
        assert!(decode_vc_repo(&json!({})).unwrap_err().is_bad_reply());
        assert!(decode_vc_repo(&json!({"writable": "true"})).unwrap_err().is_bad_reply());
        assert!(decode_vc_at(&json!({"rev": "main@1"})).unwrap_err().is_bad_reply());
        assert!(decode_vc_at(&json!({"rev": 123, "writable": false})).unwrap_err().is_bad_reply());
        assert!(decode_vc_subdir(&json!({"root": "src"})).unwrap_err().is_bad_reply());

        // Report must require all fields including `ok: bool` (never default to true)
        assert!(
            decode_agents_wait(&json!({
                "found": true,
                "summary": "s",
                "text": "t",
                "status": "ok",
                "data": null
            }))
            .unwrap_err()
            .is_bad_reply()
        );
        let valid_rep_false = decode_agents_wait(&json!({
            "found": false,
            "summary": "s",
            "text": "t",
            "status": "failed",
            "ok": false,
            "data": {"k": 1}
        }))
        .unwrap();
        assert!(!valid_rep_false.ok);

        // JudgeAsk must require `answers` entries with `prob` and `type`
        assert!(
            decode_judge_ask(&json!({
                "answers": {
                    "q1": { "id": "q1", "type": "noul", "answer": "yes", "calibrated": true }
                },
                "calibrated": true,
                "backend": "sim",
                "cached": false,
                "latency_ms": 1
            }))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_judge_check_command(&json!({
                "decision": "bogus",
                "allowed": false,
                "fast_path": true,
                "cached": false,
                "latency_us": 5
            }))
            .unwrap_err()
            .is_bad_reply()
        );

        // ExecRun: no default, no truncating `as i32`, no float coercion
        assert!(
            decode_exec_run(&json!({
                "job_id": "j1",
                "duration_ms": 1,
                "output": "",
                "lines": 0,
                "truncated": false,
                "files_changed": []
            }))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_exec_run(&json!({
                "job_id": "j1",
                "status": i64::from(i32::MAX) + 1,
                "duration_ms": 1,
                "output": "",
                "lines": 0,
                "truncated": false,
                "files_changed": []
            }))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_exec_run(&json!({
                "job_id": "j1",
                "status": 0.0,
                "duration_ms": 1,
                "output": "",
                "lines": 0,
                "truncated": false,
                "files_changed": []
            }))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_exec_run(&TineValue::Object(BTreeMap::from([
                ("job_id".into(), TineValue::String("j1".into())),
                ("status".into(), TineValue::Float(0.0)),
                ("duration_ms".into(), TineValue::Int(1)),
                ("output".into(), TineValue::String(String::new())),
                ("lines".into(), TineValue::Int(0)),
                ("truncated".into(), TineValue::Bool(false)),
                ("files_changed".into(), TineValue::Array(Vec::new())),
            ])))
            .unwrap_err()
            .is_bad_reply()
        );

        // TranscriptRead: accepts array OR canonical JSON array string; rejects invalid string/role/parts
        let arr_turns = decode_transcript_read(&json!([
            { "id": "t1", "role": "user", "parts": ["hi"] }
        ]))
        .unwrap();
        assert_eq!(arr_turns.len(), 1);
        let str_turns =
            decode_transcript_read(&json!(r#"[{"id":"t1","role":"tool","parts":[{"k":1}]}]"#))
                .unwrap();
        assert_eq!(str_turns[0].role, "tool");
        assert!(decode_transcript_read(&json!("{}")).unwrap_err().is_bad_reply());
        assert!(decode_transcript_read(&json!("not-json")).unwrap_err().is_bad_reply());
        assert!(
            decode_transcript_read(&json!([
                { "id": "t1", "role": "system", "parts": [] }
            ]))
            .unwrap_err()
            .is_bad_reply()
        );

        // TranscriptProposeEdits: handles { status, sha256 }, { ok: false, error }, and rejects invalid status
        let adopted =
            decode_transcript_propose_edits(&json!({ "status": "adopted", "sha256": "abc" }))
                .unwrap();
        assert!(adopted.is_adopted());
        let guest_err = decode_transcript_propose_edits(&json!({
            "ok": false,
            "error": { "code": "cas_mismatch", "message": "stale" }
        }))
        .unwrap_err();
        assert!(matches!(guest_err, ReplyDecodeError::GuestError { .. }));
        assert!(
            decode_transcript_propose_edits(&json!({ "status": "other", "sha256": "abc" }))
                .unwrap_err()
                .is_bad_reply()
        );

        // u32 overflow rejected (no truncating `as u32`)
        assert!(
            decode_vc_search(&json!([{
                "path": "a.rs",
                "line_no": u64::from(u32::MAX) + 1,
                "text": "x"
            }]))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_vc_blame(&json!([{
                "line_no": 1.0,
                "main_seq": 1,
                "rev": "r",
                "by": "a"
            }]))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_vc_findings(&json!([{
                "path": "a",
                "start_line": -1,
                "end_line": 1,
                "severity": "warn",
                "rule_id": "R1",
                "message": "m"
            }]))
            .unwrap_err()
            .is_bad_reply()
        );

        // ChangeStatus.conflicts & CheckRun.action_result_ids reject non-string elements
        assert!(
            decode_vc_status(&json!({
                "status": "open",
                "rev_id": "r1",
                "conflicts": ["a.rs", 123]
            }))
            .unwrap_err()
            .is_bad_reply()
        );
        assert!(
            decode_vc_check(&json!({
                "passed": true,
                "action_result_ids": [null]
            }))
            .unwrap_err()
            .is_bad_reply()
        );

        // vc.submit requires `main_seq` key (`u64 | null`)
        assert!(
            decode_vc_submit(&json!({ "state": "queued" }))
                .unwrap_err()
                .is_bad_reply()
        );
        assert_eq!(
            decode_vc_submit(&json!({ "state": "queued", "main_seq": null }))
                .unwrap()
                .main_seq,
            None
        );
        assert_eq!(
            decode_vc_submit(&json!({ "state": "landed", "main_seq": u64::MAX }))
                .unwrap()
                .main_seq,
            Some(u64::MAX)
        );
        assert!(
            decode_vc_submit(&json!({ "state": "landed", "main_seq": 42.0 }))
                .unwrap_err()
                .is_bad_reply()
        );

        // u64::MAX supported directly on serde_json::Value for clock.now & rand
        assert_eq!(decode_clock_now(&json!(u64::MAX)).unwrap(), u64::MAX);
        assert!(decode_clock_now(&json!(1.0)).unwrap_err().is_bad_reply());
        assert_eq!(
            decode_rand_u64(&json!(u64::MAX.to_string())).unwrap(),
            u64::MAX
        );
        assert!(decode_rand_u64(&json!("+5")).unwrap_err().is_bad_reply());
        assert!(
            decode_rand_range(&json!("5"), Some((0, 5)))
                .unwrap_err()
                .is_bad_reply()
        );

        // Byte array range validation (0..=255, no floats)
        assert!(decode_dir_read("repo", &json!([256])).unwrap_err().is_bad_reply());
        assert!(decode_dir_read("repo", &json!([-1])).unwrap_err().is_bad_reply());
        assert!(decode_dir_read("repo", &json!([1.0])).unwrap_err().is_bad_reply());
    }

    #[test]
    fn join_all_and_join_any_strict_decoding() {
        let rep = |ok_val: bool, summary: &str| {
            json!({
                "found": true,
                "summary": summary,
                "text": "details",
                "status": "ok",
                "ok": ok_val,
                "data": null
            })
        };

        // 1. Envelope items + direct Report item (including ok: false on Report!) + error item
        let mixed = json!([
            { "ok": true, "report": rep(true, "env-ok") },
            rep(false, "direct-report-ok-false"),
            { "ok": false, "error": "worker crashed" },
            { "ok": false, "error": { "code": "not_found", "message": "missing item" } }
        ]);
        let decoded = decode_agents_join_all(&mixed, Some(4)).unwrap();
        assert_eq!(decoded.len(), 4);
        assert_eq!(decoded[0].as_ref().unwrap().summary, "env-ok");
        assert!(!decoded[1].as_ref().unwrap().ok);
        assert_eq!(decoded[1].as_ref().unwrap().summary, "direct-report-ok-false");
        assert_eq!(decoded[2], Err(TineError::Host("worker crashed".into())));
        assert_eq!(decoded[3], Err(TineError::NotFound("missing item".into())));

        // 2. Wrong array length rejected
        assert!(
            decode_agents_join_all(&mixed, Some(3))
                .unwrap_err()
                .is_bad_reply()
        );

        // 3. Explicit `"report": null` MUST NOT fall back to outer item!
        let null_report_trap = json!([{
            "ok": true,
            "report": null,
            "found": true,
            "summary": "trap",
            "text": "trap",
            "status": "ok",
            "data": null
        }]);
        assert!(
            decode_agents_join_all(&null_report_trap, Some(1))
                .unwrap_err()
                .is_bad_reply()
        );

        // 4. `ok: false` without error rejected
        assert!(
            decode_agents_join_all(&json!([{ "ok": false }]), Some(1))
                .unwrap_err()
                .is_bad_reply()
        );

        // 5. join_any bounds and float rejection
        let any_ok = json!({ "index": 1, "report": rep(true, "winner") });
        assert_eq!(decode_agents_join_any(&any_ok, Some(2)).unwrap().index, 1);
        assert!(
            decode_agents_join_any(&any_ok, Some(1))
                .unwrap_err()
                .is_bad_reply()
        );
        assert!(
            decode_agents_join_any(&json!({ "index": 0.0, "report": rep(true, "w") }), Some(2))
                .unwrap_err()
                .is_bad_reply()
        );
    }

    #[test]
    fn validate_host_reply_exercises_all_61_wire_endpoints() {
        let rep = json!({
            "found": false,
            "summary": "s",
            "text": "t",
            "status": "ok",
            "ok": true,
            "data": null
        });
        let judge_resp = json!({
            "answers": {
                "q1": {
                    "id": "q1",
                    "type": "noul",
                    "answer": "yes",
                    "prob": 0.99,
                    "calibrated": true
                }
            },
            "calibrated": true,
            "backend": "sim",
            "cached": false,
            "latency_ms": 2
        });
        let cmd_check = json!({
            "decision": "allow",
            "allowed": true,
            "fast_path": true,
            "cached": false,
            "fail_closed": null,
            "latency_us": 12,
            "reason": null,
            "metadata": { "prompt_injection": false, "parse_error": false }
        });
        let exec_res = json!({
            "job_id": "j1",
            "status": 0,
            "duration_ms": 5,
            "output": "ok",
            "lines": 1,
            "truncated": false,
            "out_file": null,
            "files_changed": []
        });
        let transcript_turns = json!([
            { "id": "t1", "role": "user", "parts": ["hello"] }
        ]);
        let transcript_propose = json!({ "status": "adopted", "sha256": "deadbeef" });
        let transcript_stats = json!({
            "invalidated_tokens": 0,
            "preserved_prefix_tokens": 128,
            "estimated_recache_microusd": 0,
            "stats": { "turns": 1 },
            "formatted": "preserved=128"
        });
        let valid_replies: Vec<(&str, &str, serde_json::Value, bool, ReplyValidateOpts)> = vec![
            ("repo", "glob", json!(["a.rs"]), false, ReplyValidateOpts::default()),
            ("repo", "read_to_string", json!("hi"), false, ReplyValidateOpts::default()),
            ("repo", "read", json!([1, 2]), false, ReplyValidateOpts::default()),
            ("repo", "metadata", json!({"is_file": true, "is_dir": false, "len": 2}), false, ReplyValidateOpts::default()),
            ("repo", "exists", json!(true), false, ReplyValidateOpts::default()),
            ("repo", "read_dir", json!([{"name": "a", "path": "a", "is_file": true, "is_dir": false}]), false, ReplyValidateOpts::default()),
            ("repo", "file", json!({"path": "a", "writable": false}), false, ReplyValidateOpts::default()),
            ("repo", "subdir", json!({"root": "src", "writable": false}), false, ReplyValidateOpts::default()),
            ("repo", "write", json!(null), false, ReplyValidateOpts::default()),
            ("repo", "write_bytes", json!(null), false, ReplyValidateOpts::default()),
            ("repo", "create_dir_all", json!(null), false, ReplyValidateOpts::default()),
            ("repo", "remove_file", json!(null), false, ReplyValidateOpts::default()),
            ("repo", "rename", json!(null), false, ReplyValidateOpts::default()),
            ("work", "glob", json!([]), false, ReplyValidateOpts::default()),
            ("work", "read_to_string", json!(""), false, ReplyValidateOpts::default()),
            ("work", "read", json!([]), false, ReplyValidateOpts::default()),
            ("work", "metadata", json!({"is_file": false, "is_dir": true, "len": 0}), false, ReplyValidateOpts::default()),
            ("work", "exists", json!(false), false, ReplyValidateOpts::default()),
            ("work", "read_dir", json!([]), false, ReplyValidateOpts::default()),
            ("work", "file", json!({"path": "w", "writable": true}), false, ReplyValidateOpts::default()),
            ("work", "subdir", json!({"root": "out", "writable": true}), false, ReplyValidateOpts::default()),
            ("work", "write", json!(null), false, ReplyValidateOpts::default()),
            ("work", "write_bytes", json!(null), false, ReplyValidateOpts::default()),
            ("work", "create_dir_all", json!(null), false, ReplyValidateOpts::default()),
            ("work", "remove_file", json!(null), false, ReplyValidateOpts::default()),
            ("work", "rename", json!(null), false, ReplyValidateOpts::default()),
            ("agents", "spawn", json!({"id": "a1"}), false, ReplyValidateOpts::default()),
            ("agents", "send", json!(null), false, ReplyValidateOpts::default()),
            ("agents", "wait", rep.clone(), false, ReplyValidateOpts::default()),
            ("agents", "join_all", json!([{"ok": true, "report": rep.clone()}]), false, ReplyValidateOpts { expected_count: Some(1), ..Default::default() }),
            ("agents", "join_any", json!({"index": 0, "report": rep}), false, ReplyValidateOpts { remaining_count: Some(1), ..Default::default() }),
            ("judge", "ask", judge_resp.clone(), false, ReplyValidateOpts::default()),
            ("judge", "judge", judge_resp.clone(), false, ReplyValidateOpts::default()),
            ("judge", "noul", judge_resp.clone(), false, ReplyValidateOpts::default()),
            ("judge", "choice", judge_resp.clone(), false, ReplyValidateOpts::default()),
            ("judge", "score", judge_resp, false, ReplyValidateOpts::default()),
            ("judge", "check_command", cmd_check, false, ReplyValidateOpts::default()),
            ("exec", "run", exec_res.clone(), false, ReplyValidateOpts::default()),
            ("exec", "bash", exec_res.clone(), false, ReplyValidateOpts::default()),
            ("exec", "exec", exec_res, false, ReplyValidateOpts::default()),
            ("transcript", "read", transcript_turns, false, ReplyValidateOpts::default()),
            ("transcript", "propose_edits", transcript_propose, false, ReplyValidateOpts::default()),
            ("transcript", "stats", transcript_stats, false, ReplyValidateOpts::default()),
            ("clock", "now", json!(1700000000000u64), false, ReplyValidateOpts::default()),
            ("rand", "u64", json!("123"), false, ReplyValidateOpts::default()),
            ("rand", "range", json!(4), false, ReplyValidateOpts { rand_range_bounds: Some((0, 10)), ..Default::default() }),
            ("vc", "repo", json!({"writable": true}), false, ReplyValidateOpts::default()),
            ("vc", "at", json!({"rev": "main@1", "writable": true}), false, ReplyValidateOpts::default()),
            ("vc", "subdir", json!({"writable": false}), false, ReplyValidateOpts::default()),
            ("vc", "read", json!({"bytes_in_payload": true}), true, ReplyValidateOpts::default()),
            ("vc", "list", json!([{"name": "f", "kind": "file", "size": 5}]), false, ReplyValidateOpts::default()),
            ("vc", "stat", json!({"kind": "file", "size": 5, "executable": false}), false, ReplyValidateOpts::default()),
            ("vc", "diff", json!(""), false, ReplyValidateOpts::default()),
            ("vc", "search", json!([{"path": "a", "line_no": 1, "text": "x"}]), false, ReplyValidateOpts::default()),
            ("vc", "log", json!([{"seq": 1, "rev": "r", "by": "u", "desc": "d", "ts": 2}]), false, ReplyValidateOpts::default()),
            ("vc", "blame", json!([{"line_no": 1, "main_seq": 1, "rev": "r", "by": "u"}]), false, ReplyValidateOpts::default()),
            ("vc", "findings", json!([{"path": "a", "start_line": 1, "end_line": 1, "severity": "info", "rule_id": "R", "message": "m"}]), false, ReplyValidateOpts::default()),
            ("vc", "status", json!({"status": "open", "rev_id": "r1", "conflicts": []}), false, ReplyValidateOpts::default()),
            ("vc", "commit", json!({"change_id": "c1", "rev_id": "r2"}), false, ReplyValidateOpts::default()),
            ("vc", "check", json!({"passed": true, "action_result_ids": ["a1"]}), false, ReplyValidateOpts::default()),
            ("vc", "submit", json!({"state": "landed", "main_seq": 10}), false, ReplyValidateOpts::default()),
        ];

        assert_eq!(valid_replies.len(), WIRE_METHOD_SPECS.len());
        for (idx, (cap, method, val, has_raw, opts)) in valid_replies.into_iter().enumerate() {
            assert_eq!(WIRE_METHOD_SPECS[idx].capability, cap);
            assert_eq!(WIRE_METHOD_SPECS[idx].method, method);
            let envelope = json!({ "ok": true, "value": val });
            assert!(
                validate_host_reply(cap, method, &envelope, has_raw, opts).is_ok(),
                "expected {cap}.{method} valid"
            );
            let tine_env = serde_to_tine_value(envelope);
            assert!(
                validate_host_reply(cap, method, &tine_env, has_raw, opts).is_ok(),
                "expected {cap}.{method} valid on TineValue"
            );
        }
    }

    #[test]
    fn cx_routes_through_reply_schema_and_panics_on_bad_reply() {
        // GuestError returns catchable Err(TineError), while BadReply panics uncatchably
        let backend_err = Arc::new(MockBackend::new(vec![Err(TineError::NotFound(
            "no repo".into(),
        ))]));
        let cx_err = Cx::from_backend(backend_err);
        let res = block_on(cx_err.vc.repo("missing"));
        assert!(matches!(res, Err(TineError::NotFound(_))));

        let bad_vc_repo = serde_to_tine_value(json!({ "repo": "billing" })); // missing `writable`
        let backend_bad = Arc::new(MockBackend::new(vec![Ok(bad_vc_repo)]));
        let cx_bad = Cx::from_backend(backend_bad);
        let panic_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(cx_bad.vc.repo("billing"))
        }));
        let Err(payload) = panic_res else {
            panic!("missing writable must panic with bad_reply");
        };
        let msg = payload
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or("");
        assert!(
            msg.starts_with("bad_reply: vc.repo:"),
            "unexpected panic message: {msg}"
        );

        // join_all bad_reply (null report) must also panic with bad_reply rather than returning Err
        let backend_join = Arc::new(MockBackend::new(vec![
            Ok(serde_to_tine_value(json!({ "id": "a1" }))),
            Ok(serde_to_tine_value(json!([{ "ok": true, "report": null }]))),
        ]));
        let cx_join = Cx::from_backend(backend_join);
        let join_panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on(async {
                let h = cx_join.agents.spawn(crate::cx::Task::new("t")).await.unwrap();
                crate::cx::join_all(vec![h]).await
            })
        }));
        assert!(join_panic.is_err());

        // Report::from_json_value returns Err(TineError) for user callers without panicking
        let bad_rep = serde_to_tine_value(json!({
            "found": true,
            "summary": "s",
            "text": "t",
            "status": "ok",
            "data": null
        }));
        assert!(crate::cx::Report::from_json_value(&bad_rep).is_err());
    }

    #[test]
    fn base64_and_vc_read_compact_b64_roundtrip_and_rejections() {
        let all_bytes: Vec<u8> = (0..=255).collect();
        for slice in [
            &b""[..],
            &b"f"[..],
            &b"fo"[..],
            &b"foo"[..],
            &b"foob"[..],
            &b"fooba"[..],
            &b"foobar"[..],
            &all_bytes[..],
        ] {
            let enc = encode_base64(slice);
            let dec = decode_base64(&enc).expect("valid base64 roundtrip");
            assert_eq!(dec.as_slice(), slice);
        }
        assert_eq!(encode_base64(b"hello"), "aGVsbG8=");

        // Invalid base64 forms: bad length, bad chars, bad padding, non-zero trailing pad bits
        for bad_b64 in ["abc", "ab$d", "aa=a", "a===", "====", "aGVsbG8=aGVs", "QR=="] {
            assert!(
                decode_base64(bad_b64).is_err(),
                "expected decode_base64 to reject `{bad_b64}`"
            );
        }

        // `vc.read` accepts `{ bytes_b64, object_id? }` in both PayloadRef-less decode & strict bytes decode
        let b64_payload = encode_base64(b"\x00\xffbinary-vc-data");
        assert_eq!(
            decode_vc_read_bytes(&json!({
                "bytes_b64": b64_payload,
                "object_id": "blake3:0000000000000000000000000000000000000000000000000000000000000000"
            }))
            .unwrap(),
            b"\x00\xffbinary-vc-data"
        );
        assert_eq!(
            decode_vc_read(&serde_to_tine_value(json!({ "bytes_b64": "AQID" }))).unwrap(),
            DecodedVcRead::Bytes(vec![1, 2, 3])
        );

        // Reject mutually exclusive combinations and non-string / invalid base64
        for bad_vc in [
            json!({ "bytes": [1, 2], "bytes_b64": "AQI=" }),
            json!({ "bytes_in_payload": true, "bytes_b64": "AQI=" }),
            json!({ "bytes_b64": 123 }),
            json!({ "bytes_b64": "not-valid-b64!" }),
        ] {
            assert!(
                decode_vc_read(&bad_vc).unwrap_err().is_bad_reply(),
                "expected BadReply for {bad_vc}"
            );
        }
        assert!(
            parse_host_reply(
                "vc",
                "read",
                &json!({ "ok": true, "value": { "bytes_in_payload": true, "bytes_b64": "AQI=" } }),
                true
            )
            .unwrap_err()
            .is_bad_reply()
        );
    }
}

