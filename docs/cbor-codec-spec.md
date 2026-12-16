# Tine Canonical CBOR & Binary Frame Codec Specification

This document specifies the standalone binary frame envelope and strict canonical [RFC 8949 §4.2](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2) CBOR codec implemented by `tine_proto::cbor` and `tine_proto::frame`.

---

## 1. Binary Frame Envelope

Every message on a framed stream uses big-endian length prefixes:

```text
<<FrameLen:32/big-unsigned, HeaderLen:32/big-unsigned, Header:HeaderLen/bytes, RawPayload/bytes>>
```

- `FrameLen`: byte length of `[HeaderLen:4][Header][RawPayload]` following the 4-byte `FrameLen` prefix:
  - `FrameLen == 4 + HeaderLen + RawPayload.len()`
- `HeaderLen`: byte length of `Header`. Must satisfy `HeaderLen >= 1` and `HeaderLen <= FrameLen - 4`.
- `Header`: CBOR-encoded (or UTF-8 JSON-encoded, when JSON mode is configured) map/object.
  - When decoding a full frame (`FrameCodec::decode_frame_body`), the decoded `Header` **must** be a CBOR map (`major 5`) / JSON object.
- `RawPayload`: zero or more raw opaque binary bytes (`FrameLen - 4 - HeaderLen` bytes), carried outside the CBOR header to avoid per-byte serialization overhead for large binaries (bytecode, snapshots, file blobs).

### Resource Bounds (`FrameLimits`)

`FrameCodec` validates frame bounds before allocating or decoding container trees:

| Limit | Default | Description |
|---|---:|---|
| `max_frame_bytes` | `4,194,304` (4 MiB) | Maximum allowed `FrameLen` for control/standard frames |
| `max_chunk_bytes` | `1,048,576` (1 MiB) | Maximum allowed `RawPayload` chunk size for streaming |
| `max_json_depth` | `64` | Maximum container (`array` / `map`) nesting depth enforced before heap allocation |

---

## 2. Canonical CBOR Codec Rules (`tine_proto::cbor`)

`tine_proto::cbor` implements a zero-recursion, pure-Rust canonical CBOR subset mapping to/from `serde_json::Value`.

### 2.1 Decoder Rules & Strict Rejections

Both the pre-allocation depth validator (`check_cbor_depth`) and full decoder (`decode_cbor`) enforce the following rules strictly:

1. **Map keys must be UTF-8 text strings (`major 3`) at every nesting depth:**
   - Every map key in both root and nested maps (`major 5`) is decoded with `read_map_key`, which requires `major == 3`, canonical length encoding, and valid UTF-8. Non-string keys (integers, floats, byte strings, booleans, arrays, maps, `null`) at any nesting depth are rejected as `InvalidCbor`.
   - Duplicate keys within the same CBOR map are rejected as `InvalidCbor`.
2. **Signed integer bounds (`i64::MIN` clamp):**
   - Unsigned integers (`major 0`) accept `0 ..= u64::MAX` (`18,446,744,073,709,551,615`).
   - Negative integers (`major 1`, representing `-1 - arg`) are clamped to `i64::MIN` (`-9,223,372,036,854,775,808`). Encodings whose negative magnitude exceeds `i64::MIN` (`arg >= 2^63`, representing `-2^64 ..= -2^63 - 1`) are rejected as `InvalidCbor`.
3. **CBOR semantic tags (`major 6`), non-canonical encodings, and unsupported items are rejected in `check_cbor_depth`:**
   - **Semantic tags (`major 6`):** unconditionally rejected anywhere in the buffer during `check_cbor_depth`.
   - **Non-canonical integer/length headers:** `read_canonical_uint` rejects overlong encodings on `major 0..=5` (`ai = 24` with value `< 24`, `ai = 25` with value `<= 255`, `ai = 26` with value `<= 65535`, `ai = 27` with value `<= 2^32 - 1`) as well as reserved additional info (`28..=30`).
   - **Indefinite-length items & break code:** `ai = 31` on `major 0..=5` and break stop byte `0xff` (`major 7, ai = 31`) are unconditionally rejected.
   - **Floating-point & simple values (`major 7`):** only `false` (`0xf4`), `true` (`0xf5`), `null` (`0xf6`), IEEE 754 `f16` (`ai = 25`), `f32` (`ai = 26`), and `f64` (`ai = 27`) are supported. Non-finite floats (`NaN`, `+Inf`, `-Inf`) and all other simple values (including `undefined` / `0xf7`) are rejected.
   - **Nesting, length bounds, UTF-8, & trailing bytes:** Nesting deeper than `max_json_depth` fails pre-scan with `JsonNestingExceeded`. Declared array/map counts larger than remaining packet bytes fail before allocation. Invalid UTF-8 in `major 3` strings, empty buffers, truncated items, and trailing bytes after the root CBOR item are all rejected as `InvalidCbor`.
4. **Byte strings (`major 2`) vs. outbound byte arrays (`major 4`):**
   - Incoming CBOR byte strings (`major 2`) decode to arrays of unsigned 8-bit integers (`[0..=255]`).
   - Outbound byte sequences carried in structured headers encode as definite-length CBOR arrays (`major 4`) of canonical `u8` integers (`major 0`). Large binary transfers should use the frame's `RawPayload` trailer.

### 2.2 Encoder Rules (`encode_cbor`)

Outbound encoding produces deterministic RFC 8949 §4.2 canonical CBOR:

- **Integers & lengths:** shortest canonical encoding (`0..=23`, 1-byte `ai=24`, 2-byte `ai=25`, 4-byte `ai=26`, or 8-byte `ai=27`).
- **Map key ordering (RFC 8949 §4.2.1):** map entries are sorted by `(utf8_byte_length, raw_utf8_bytes)` before emitting keys and values.
- **Floats:** encoded in the shortest IEEE 754 width (`f16` `0xf9`, else `f32` `0xfa`, else `f64` `0xfb`) that preserves the exact `f64` value; non-finite floats fail with `InvalidCbor`.
- **Text strings (`major 3`):** UTF-8 encoded with shortest canonical byte-length prefix.

---

## 3. Cross-Language Conformance Vectors

Golden test vectors live in [`fixtures/cbor_conformance/vectors.json`](../fixtures/cbor_conformance/vectors.json) (schema `version: 1`) and are verified by `tine_proto`'s `cbor_conformance` test target. External runtimes targeting codec compatibility can validate against four vector groups:

- `encode_decode_roundtrip`: JSON values paired with their exact canonical RFC 8949 lowercase hex bytes (`encode_cbor` must emit identical bytes; `decode_cbor` must recover the equal JSON value).
- `decode_only_valid`: Valid non-canonical CBOR inputs accepted by the decoder (e.g., `major 2` byte strings decoding to `[u8]`, maps whose keys arrive in non-sorted order).
- `decode_reject`: Invalid or forbidden inputs paired with expected failure kinds (`"invalid_cbor"` or `"json_nesting_exceeded"`) and optional `max_depth`.
- `frame_vectors`: Complete wire packets (`FrameLen || HeaderLen || Header || RawPayload`) paired with expected decoded JSON headers and raw payload hex.
