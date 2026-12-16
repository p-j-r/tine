#![forbid(unsafe_code)]

use std::io::Cursor;
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::Value as JsonValue;
use tine_proto::{
    FrameCodec, FrameError, FrameLimits, WireEncoding, check_cbor_depth, decode_cbor, encode_cbor,
};

#[derive(Debug, Deserialize)]
struct ConformanceFile {
    version: u32,
    default_max_depth: usize,
    encode_decode_roundtrip: Vec<RoundtripVector>,
    decode_only_valid: Vec<DecodeOnlyVector>,
    decode_reject: Vec<RejectVector>,
    frame_vectors: Vec<FrameVector>,
}

#[derive(Debug, Deserialize)]
struct RoundtripVector {
    name: String,
    json: JsonValue,
    cbor_hex: String,
}

#[derive(Debug, Deserialize)]
struct DecodeOnlyVector {
    name: String,
    cbor_hex: String,
    expected_json: JsonValue,
}

#[derive(Debug, Deserialize)]
struct RejectVector {
    name: String,
    cbor_hex: String,
    expected_error: String,
    #[serde(default)]
    max_depth: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct FrameVector {
    name: String,
    header: JsonValue,
    payload_hex: String,
    wire_hex: String,
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in `{s}`");
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    let (pairs, _) = raw.as_chunks::<2>();
    for pair in pairs {
        let hi = (pair[0] as char).to_digit(16).expect("valid hex digit");
        let lo = (pair[1] as char).to_digit(16).expect("valid hex digit");
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

#[test]
fn cbor_conformance_vectors_match_byte_for_byte() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("fixtures/cbor_conformance/vectors.json");
    let raw = std::fs::read_to_string(&path).expect("read vectors.json");
    let suite: ConformanceFile = serde_json::from_str(&raw).expect("parse vectors.json");
    assert_eq!(suite.version, 1);

    // 1. Canonical encode + decode roundtrip vectors
    for vec in &suite.encode_decode_roundtrip {
        let encoded =
            encode_cbor(&vec.json).unwrap_or_else(|e| panic!("{}: encode failed: {e}", vec.name));
        let encoded_hex = hex_encode(&encoded);
        assert_eq!(
            encoded_hex, vec.cbor_hex,
            "{}: encoded hex mismatch",
            vec.name
        );

        let wire = hex_decode(&vec.cbor_hex);
        check_cbor_depth(&wire, suite.default_max_depth)
            .unwrap_or_else(|e| panic!("{}: depth check failed: {e}", vec.name));
        let decoded = decode_cbor(&wire, suite.default_max_depth)
            .unwrap_or_else(|e| panic!("{}: decode failed: {e}", vec.name));
        assert_eq!(decoded, vec.json, "{}: decoded JSON mismatch", vec.name);
    }

    // 2. Decode-only valid vectors (e.g., major-2 byte strings, unsorted map keys)
    for vec in &suite.decode_only_valid {
        let wire = hex_decode(&vec.cbor_hex);
        check_cbor_depth(&wire, suite.default_max_depth)
            .unwrap_or_else(|e| panic!("{}: depth check failed: {e}", vec.name));
        let decoded = decode_cbor(&wire, suite.default_max_depth)
            .unwrap_or_else(|e| panic!("{}: decode failed: {e}", vec.name));
        assert_eq!(
            decoded, vec.expected_json,
            "{}: decoded JSON mismatch",
            vec.name
        );
    }

    // 3. Rejection vectors (must fail decode_cbor with exact error category; semantic tags &
    //    non-canonical integers/lengths must also fail check_cbor_depth before allocation)
    for vec in &suite.decode_reject {
        let wire = hex_decode(&vec.cbor_hex);
        let max_depth = vec.max_depth.unwrap_or(suite.default_max_depth);
        let err = decode_cbor(&wire, max_depth)
            .expect_err(&format!("{}: expected rejection, got Ok", vec.name));
        match vec.expected_error.as_str() {
            "invalid_cbor" => assert!(
                matches!(err, FrameError::InvalidCbor(_)),
                "{}: expected InvalidCbor, got {err:?}",
                vec.name
            ),
            "json_nesting_exceeded" => assert!(
                matches!(err, FrameError::JsonNestingExceeded { .. }),
                "{}: expected JsonNestingExceeded, got {err:?}",
                vec.name
            ),
            other => panic!("{}: unknown expected_error `{other}`", vec.name),
        }
        if matches!(err, FrameError::JsonNestingExceeded { .. })
            || vec.name.contains("semantic_tag")
            || vec.name.contains("noncanonical")
            || vec.name.contains("indefinite")
            || vec.name.contains("bare_break")
            || vec.name.contains("trailing")
            || vec.name.contains("empty")
        {
            assert!(
                check_cbor_depth(&wire, max_depth).is_err(),
                "{}: expected check_cbor_depth to reject before allocation",
                vec.name
            );
        }
    }

    // 4. Framed wire envelope conformance vectors
    let codec = FrameCodec {
        limits: FrameLimits::default(),
        encoding: WireEncoding::Cbor,
    };
    for vec in &suite.frame_vectors {
        let payload = hex_decode(&vec.payload_hex);
        let encoded = codec
            .encode_typed_frame(&vec.header, &payload)
            .unwrap_or_else(|e| panic!("{}: frame encode failed: {e}", vec.name));
        assert_eq!(
            hex_encode(&encoded),
            vec.wire_hex,
            "{}: frame wire hex mismatch",
            vec.name
        );

        let expected_wire = hex_decode(&vec.wire_hex);
        let decoded = codec
            .read_frame(&mut Cursor::new(expected_wire))
            .unwrap_or_else(|e| panic!("{}: frame decode failed: {e}", vec.name));
        assert_eq!(
            decoded.header, vec.header,
            "{}: frame header mismatch",
            vec.name
        );
        assert_eq!(
            decoded.payload, payload,
            "{}: frame payload mismatch",
            vec.name
        );
    }
}
