#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use serde_json::{Value as JsonValue, json};
use tine_proto::{
    CapProfile, CheckDiagnostic, CheckReq, DEFAULT_CLOCK_SEED, DEFAULT_MAX_CHUNK_BYTES,
    DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_OVERLAY_BYTES,
    DEFAULT_MAX_OVERLAY_ENTRIES, DEFAULT_PROTECTED_VC_PATHS, DEFAULT_RAND_SEED, FrameCodec,
    FrameError, FrameLimits, FsGrantConfig, GrantConfig, HostLimits, ModuleReplyMsg,
    OVERLAY_MANIFEST_VERSION, OverlayCommitReq, OverlayEntry, OverlayGrantConfig,
    OverlayManifest, PROTOCOL_NAME, PROTOCOL_VERSION, PROTOCOL_VERSION_CBOR,
    PROTOCOL_VERSION_JSON, RawFrame, ReadFrameOutcome, RestoreReq, ResumeReplyMsg, ResumeReq,
    SessionIdReq, StartReq, VcGrantConfig, WireEncoding, WotErrorKind, check_cbor_depth,
    check_json_depth, decode_cbor, default_protected_vc_paths, encode_cbor,
    is_protected_vc_path, is_protected_vc_path_with, map_wot_error_code, normalize_relative_path,
};

struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.len());
            out[..n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        match self.rx.recv() {
            Ok(chunk) => {
                let n = chunk.len().min(out.len());
                out[..n].copy_from_slice(&chunk[..n]);
                self.buf = chunk;
                self.pos = n;
                Ok(n)
            }
            Err(_) => Ok(0),
        }
    }
}

struct ChannelWriter {
    tx: mpsc::Sender<Vec<u8>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !buf.is_empty() {
            self.tx
                .send(buf.to_vec())
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn duplex_pipes() -> ((ChannelReader, ChannelWriter), (ChannelReader, ChannelWriter)) {
    let (a_tx, a_rx) = mpsc::channel();
    let (b_tx, b_rx) = mpsc::channel();
    (
        (
            ChannelReader {
                rx: a_rx,
                buf: Vec::new(),
                pos: 0,
            },
            ChannelWriter { tx: b_tx },
        ),
        (
            ChannelReader {
                rx: b_rx,
                buf: Vec::new(),
                pos: 0,
            },
            ChannelWriter { tx: a_tx },
        ),
    )
}

#[test]
fn cap_profile_presets_helpers_parsing_display_and_serde() {
    assert_eq!(CapProfile::default(), CapProfile::WOT);
    assert!(CapProfile::WOT.has(CapProfile::VC));
    assert!(CapProfile::WOT.allows_vc_write());
    assert!(!CapProfile::WOT.has(CapProfile::REPO));
    assert!(CapProfile::WOT.allows_cx_field("vc"));
    assert!(CapProfile::WOT.allows_cx_field("work"));
    assert!(!CapProfile::WOT.allows_cx_field("repo"));
    assert!(!CapProfile::WOT.allows_cx_field("nonexistent"));

    assert!(CapProfile::WOT_RO.has(CapProfile::VC));
    assert!(!CapProfile::WOT_RO.allows_vc_write());
    assert!(!CapProfile::WOT_RO.has(CapProfile::REPO));

    assert!(CapProfile::LOCAL.has(CapProfile::REPO));
    assert!(!CapProfile::LOCAL.has(CapProfile::VC));
    assert!(!CapProfile::LOCAL.allows_vc_write());

    assert_eq!(CapProfile::PURE, CapProfile::from_bits(CapProfile::CLOCK | CapProfile::RAND));
    assert_eq!(CapProfile::NONE.bits(), 0);
    assert!(!CapProfile::NONE.has(0));

    // from_bits masks out bits above ALL
    let masked = CapProfile::from_bits(u16::MAX);
    assert_eq!(masked, CapProfile::ALL);

    // VC_WRITE alone does not count as allows_vc_write without VC
    let vc_write_only = CapProfile::NONE.with(CapProfile::VC_WRITE);
    assert!(vc_write_only.has(CapProfile::VC_WRITE));
    assert!(!vc_write_only.allows_vc_write());
    assert!(vc_write_only.with(CapProfile::VC).allows_vc_write());
    assert_eq!(
        CapProfile::WOT.without(CapProfile::VC_WRITE),
        CapProfile::WOT_RO
    );

    // field_bit mapping
    for field in [
        "vc",
        "repo",
        "work",
        "agents",
        "judge",
        "exec",
        "transcript",
        "clock",
        "rand",
    ] {
        assert!(CapProfile::field_bit(field).is_some());
        assert!(CapProfile::ALL.allows_cx_field(field));
    }
    assert_eq!(CapProfile::field_bit("fs"), None);

    // from_name presets and tokens (case-insensitive, trimmed)
    assert_eq!(CapProfile::from_name(" WOT ").unwrap(), CapProfile::WOT);
    assert_eq!(CapProfile::from_name("wot-ro").unwrap(), CapProfile::WOT_RO);
    assert_eq!(CapProfile::from_name("WOT_RO").unwrap(), CapProfile::WOT_RO);
    assert_eq!(CapProfile::from_name("local").unwrap(), CapProfile::LOCAL);
    assert_eq!(CapProfile::from_name("full").unwrap(), CapProfile::ALL);
    assert_eq!(CapProfile::from_name("ALL").unwrap(), CapProfile::ALL);
    assert_eq!(CapProfile::from_name("pure").unwrap(), CapProfile::PURE);
    assert_eq!(CapProfile::from_name("none").unwrap(), CapProfile::NONE);

    let custom = CapProfile::from_name(" vc , vc-write , Work , clock ").unwrap();
    assert_eq!(
        custom,
        CapProfile::from_bits(CapProfile::VC | CapProfile::VC_WRITE | CapProfile::WORK | CapProfile::CLOCK)
    );
    assert_eq!(
        CapProfile::from_name("vc_write").unwrap(),
        CapProfile::from_bits(CapProfile::VC_WRITE)
    );

    // Display & roundtrip
    assert_eq!(CapProfile::WOT.to_string(), "wot");
    assert_eq!(CapProfile::WOT_RO.to_string(), "wot-ro");
    assert_eq!(CapProfile::LOCAL.to_string(), "local");
    assert_eq!(CapProfile::ALL.to_string(), "all");
    assert_eq!(CapProfile::PURE.to_string(), "pure");
    assert_eq!(CapProfile::NONE.to_string(), "none");
    let custom_str = custom.to_string();
    assert_eq!(custom_str, "vc,vc-write,work,clock");
    assert_eq!(CapProfile::from_name(&custom_str).unwrap(), custom);

    // Invalid names
    assert!(CapProfile::from_name("").is_err());
    assert!(CapProfile::from_name("   ").is_err());
    assert!(CapProfile::from_name("vc,").is_err());
    assert!(CapProfile::from_name(",vc").is_err());
    assert!(CapProfile::from_name("vc,,work").is_err());
    assert!(CapProfile::from_name("wot,none").is_err());
    assert!(CapProfile::from_name("bogus").is_err());

    // Serde: serializes Display string, deserializes string or u16
    assert_eq!(serde_json::to_string(&CapProfile::WOT_RO).unwrap(), "\"wot-ro\"");
    assert_eq!(
        serde_json::from_str::<CapProfile>("\"wot-ro\"").unwrap(),
        CapProfile::WOT_RO
    );
    let pure_bits: u16 = CapProfile::PURE.bits();
    assert_eq!(
        serde_json::from_str::<CapProfile>(&pure_bits.to_string()).unwrap(),
        CapProfile::PURE
    );
    assert_eq!(
        serde_json::from_str::<CapProfile>("65535").unwrap(),
        CapProfile::ALL
    );
    assert!(serde_json::from_str::<CapProfile>("70000").is_err());
    assert!(serde_json::from_str::<CapProfile>("-1").is_err());
    assert!(serde_json::from_str::<CapProfile>("\"unknown\"").is_err());
}

#[test]
fn wot_path_normalization_protected_paths_and_error_mapping() {
    assert_eq!(
        DEFAULT_PROTECTED_VC_PATHS,
        &[".wot", ".eh", "OWNERS", "protected_paths"]
    );
    assert_eq!(
        default_protected_vc_paths(),
        vec![".wot", ".eh", "OWNERS", "protected_paths"]
    );

    // Relative path normalization
    assert_eq!(normalize_relative_path("").unwrap(), ".");
    assert_eq!(normalize_relative_path(".").unwrap(), ".");
    assert_eq!(normalize_relative_path("././").unwrap(), ".");
    assert_eq!(normalize_relative_path("src//db/./mod.rs").unwrap(), "src/db/mod.rs");
    assert_eq!(normalize_relative_path(r"src\db\mod.rs").unwrap(), "src/db/mod.rs");
    assert_eq!(normalize_relative_path("a/b/../c").unwrap(), "a/c");
    assert!(normalize_relative_path("/etc/passwd").is_err());
    assert!(normalize_relative_path("../escape").is_err());
    assert!(normalize_relative_path("a/../../escape").is_err());
    for drive in [
        "C:foo",
        "C:/foo",
        r"C:\foo",
        "c:bar",
        "./C:foo",
        "a/../C:foo",
        "C:foo/../bar",
    ] {
        assert!(
            normalize_relative_path(drive).is_err(),
            "must reject drive prefix `{drive}`"
        );
    }
    assert_eq!(normalize_relative_path("src/foo:bar").unwrap(), "src/foo:bar");
    let nul_err = normalize_relative_path("foo\0bar").unwrap_err();
    assert!(nul_err.contains("NUL"));

    // Protected path checks
    assert!(!is_protected_vc_path("."));
    assert!(!is_protected_vc_path("./"));
    assert!(is_protected_vc_path(".wot/config"));
    assert!(is_protected_vc_path("./.wot/config"));
    assert!(is_protected_vc_path("././.eh/state.json"));
    assert!(is_protected_vc_path("src/OWNERS"));
    assert!(is_protected_vc_path("protected_paths"));
    assert!(!is_protected_vc_path("src/main.rs"));

    let git_protected = vec![".git".to_string(), ".github/workflows".to_string()];
    assert!(is_protected_vc_path_with(".git/config", &git_protected));
    assert!(is_protected_vc_path_with("sub/.git/HEAD", &git_protected));
    assert!(is_protected_vc_path_with("./.git", &git_protected));
    assert!(is_protected_vc_path_with(
        ".github/workflows/ci.yml",
        &git_protected
    ));
    assert!(!is_protected_vc_path_with(".github/CODEOWNERS", &git_protected));
    assert!(!is_protected_vc_path_with(".wot/config", &git_protected));
    assert!(!is_protected_vc_path_with(".", &git_protected));
    assert!(!is_protected_vc_path_with("./", &git_protected));
    assert!(!is_protected_vc_path_with("src/lib.rs", &[]));

    // Unnormalized protected_paths entries still match normalized paths cleanly
    let unnormalized_protected = vec![
        "./.github//workflows".to_string(),
        r".gitlab\ci".to_string(),
        "./.git/".to_string(),
    ];
    assert!(is_protected_vc_path_with(
        ".github/workflows/ci.yml",
        &unnormalized_protected
    ));
    assert!(is_protected_vc_path_with(
        ".github/workflows",
        &unnormalized_protected
    ));
    assert!(!is_protected_vc_path_with(
        ".github/workflows2/ci.yml",
        &unnormalized_protected
    ));
    assert!(is_protected_vc_path_with(
        ".gitlab/ci/build.yml",
        &unnormalized_protected
    ));
    assert!(is_protected_vc_path_with(
        "sub/.git/config",
        &unnormalized_protected
    ));

    // Wot error code mapping
    assert_eq!(map_wot_error_code("not_found"), WotErrorKind::NotFound);
    assert_eq!(map_wot_error_code("purged"), WotErrorKind::NotFound);
    assert_eq!(map_wot_error_code("acl_denied"), WotErrorKind::PermissionDenied);
    assert_eq!(map_wot_error_code("grant_denied"), WotErrorKind::PermissionDenied);
    assert_eq!(map_wot_error_code("cas_mismatch"), WotErrorKind::Conflict);
    assert_eq!(map_wot_error_code("ambiguous_prefix"), WotErrorKind::Conflict);
    assert_eq!(map_wot_error_code("check_failed"), WotErrorKind::Rejected);
    assert_eq!(
        map_wot_error_code("owners_approval_missing"),
        WotErrorKind::Rejected
    );
    assert_eq!(map_wot_error_code("waiting_on_parent"), WotErrorKind::Rejected);
    assert_eq!(
        map_wot_error_code("size_limit_exceeded"),
        WotErrorKind::TooLarge
    );
    assert_eq!(
        map_wot_error_code("brain_unreachable"),
        WotErrorKind::Unavailable
    );
    assert_eq!(map_wot_error_code("unknown_code"), WotErrorKind::Other);
}

#[test]
fn cbor_rfc8949_canonical_vectors_and_key_ordering() {
    // 1. RFC 8949 Appendix A canonical test vectors
    let vectors: Vec<(JsonValue, Vec<u8>)> = vec![
        (json!(0), vec![0x00]),
        (json!(1), vec![0x01]),
        (json!(10), vec![0x0a]),
        (json!(23), vec![0x17]),
        (json!(24), vec![0x18, 0x18]),
        (json!(25), vec![0x18, 0x19]),
        (json!(100), vec![0x18, 0x64]),
        (json!(1000), vec![0x19, 0x03, 0xe8]),
        (json!(1_000_000), vec![0x1a, 0x00, 0x0f, 0x42, 0x40]),
        (
            json!(1_000_000_000_000u64),
            vec![0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00],
        ),
        (json!(u64::MAX), vec![0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        (json!(-1), vec![0x20]),
        (json!(-10), vec![0x29]),
        (json!(-100), vec![0x38, 0x63]),
        (json!(-1000), vec![0x39, 0x03, 0xe7]),
        (
            json!(i64::MIN),
            vec![0x3b, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (json!(0.0), vec![0xf9, 0x00, 0x00]),
        (json!(1.0), vec![0xf9, 0x3c, 0x00]),
        (json!(1.5), vec![0xf9, 0x3e, 0x00]),
        (json!(65504.0), vec![0xf9, 0x7b, 0xff]),
        (json!(5.960464477539063e-8_f64), vec![0xf9, 0x00, 0x01]),
        (json!(6.103515625e-5_f64), vec![0xf9, 0x04, 0x00]),
        (json!(-4.0), vec![0xf9, 0xc4, 0x00]),
        (json!(100000.0), vec![0xfa, 0x47, 0xc3, 0x50, 0x00]),
        (json!(3.4028234663852886e+38_f64), vec![0xfa, 0x7f, 0x7f, 0xff, 0xff]),
        (json!(1.1), vec![0xfb, 0x3f, 0xf1, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a]),
        (json!(-4.1), vec![0xfb, 0xc0, 0x10, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66]),
        (json!(1.0e+300_f64), vec![0xfb, 0x7e, 0x37, 0xe4, 0x3c, 0x88, 0x00, 0x75, 0x9c]),
        (json!(false), vec![0xf4]),
        (json!(true), vec![0xf5]),
        (json!(null), vec![0xf6]),
        (json!(""), vec![0x60]),
        (json!("a"), vec![0x61, 0x61]),
        (json!("IETF"), vec![0x64, 0x49, 0x45, 0x54, 0x46]),
        (json!("\u{10151}"), vec![0x64, 0xf0, 0x90, 0x85, 0x91]),
        (json!([]), vec![0x80]),
        (json!([1, 2, 3]), vec![0x83, 0x01, 0x02, 0x03]),
        (
            json!([1, [2, 3], [4, 5]]),
            vec![0x83, 0x01, 0x82, 0x02, 0x03, 0x82, 0x04, 0x05],
        ),
        (json!({}), vec![0xa0]),
        (
            json!({"a": 1, "b": [2, 3]}),
            vec![0xa2, 0x61, 0x61, 0x01, 0x61, 0x62, 0x82, 0x02, 0x03],
        ),
    ];

    for (val, expected) in vectors {
        let encoded = encode_cbor(&val).unwrap();
        assert_eq!(encoded, expected, "encode mismatch for {val}");
        let decoded = decode_cbor(&encoded, DEFAULT_MAX_JSON_DEPTH).unwrap();
        assert_eq!(decoded, val, "decode mismatch for {val}");
    }

    // Negative zero (-0.0) encodes as 0xf9 0x80 0x00 and preserves sign bit through f16 roundtrip.
    let neg_zero = JsonValue::Number(serde_json::Number::from_f64(-0.0).unwrap());
    let nz_enc = encode_cbor(&neg_zero).unwrap();
    assert_eq!(nz_enc, vec![0xf9, 0x80, 0x00]);
    let nz_dec = decode_cbor(&nz_enc, DEFAULT_MAX_JSON_DEPTH).unwrap();
    assert_eq!(nz_dec.as_f64().unwrap().to_bits(), (-0.0_f64).to_bits());

    // 2. Canonical RFC 8949 §4.2.1 map-key ordering: length-first then bytewise lexicographic!
    // serde_json::Map stores keys alphabetically ("", "10", "2", "a", "aa", "b"),
    // whereas RFC 8949 orders them: "", "2", "a", "b", "10", "aa".
    let unsorted_like = json!({
        "aa": 5,
        "10": 4,
        "b": 3,
        "a": 2,
        "2": 1,
        "": 0,
    });
    let enc_map = encode_cbor(&unsorted_like).unwrap();
    let expected_map = vec![
        0xa6, // map of 6
        0x60, 0x00, // "" -> 0
        0x61, b'2', 0x01, // "2" -> 1
        0x61, b'a', 0x02, // "a" -> 2
        0x61, b'b', 0x03, // "b" -> 3
        0x62, b'1', b'0', 0x04, // "10" -> 4
        0x62, b'a', b'a', 0x05, // "aa" -> 5
    ];
    assert_eq!(enc_map, expected_map);
    assert_eq!(
        decode_cbor(&enc_map, DEFAULT_MAX_JSON_DEPTH).unwrap(),
        unsorted_like
    );

    // Full roundtrip across diverse JSON types
    let complex = json!({
        "op": "start",
        "null_field": null,
        "flag_t": true,
        "flag_f": false,
        "small_zero": 0,
        "small_max": 255,
        "int32_pos": 100_000,
        "int32_neg": -42,
        "int32_min": i32::MIN,
        "int32_max": i32::MAX,
        "big_pos": i64::MAX,
        "big_u64_max": u64::MAX,
        "big_neg": i64::MIN,
        "big_neg_mid": -(1i64 << 40),
        "float": -12.34567,
        "float_zero": 0.0,
        "empty_arr": [],
        "nested": [1, "true", "false", "nil", "custom_string", {"héllo": "🦀"}],
    });
    let cbor = encode_cbor(&complex).unwrap();
    assert_eq!(decode_cbor(&cbor, DEFAULT_MAX_JSON_DEPTH).unwrap(), complex);
}

#[test]
fn cbor_decodes_byte_strings_and_rejects_noncanonical_and_malformed_inputs() {
    // 1. Major 2 byte string decodes cleanly as array of u8
    let bstr_map = [0xa1, 0x61, b'b', 0x43, 0x00, 0x7f, 0xff];
    assert_eq!(
        decode_cbor(&bstr_map, 16).unwrap(),
        json!({"b": [0, 127, 255]})
    );

    // 2. Depth bound enforcement (64 ok, 65 fails, 10,000-deep bomb fails iteratively in check_cbor_depth)
    let mut depth_64 = vec![0x81; 64];
    depth_64.extend_from_slice(&[0x18, 42]);
    assert!(check_cbor_depth(&depth_64, 64).is_ok());
    assert!(decode_cbor(&depth_64, 64).is_ok());
    assert!(matches!(
        check_cbor_depth(&depth_64, 63),
        Err(FrameError::JsonNestingExceeded { depth: 64, max: 63 })
    ));
    assert!(matches!(
        decode_cbor(&depth_64, 63),
        Err(FrameError::JsonNestingExceeded { depth: 64, max: 63 })
    ));

    let mut bomb = vec![0x81; 10_000];
    bomb.push(0x01);
    assert!(matches!(
        check_cbor_depth(&bomb, DEFAULT_MAX_JSON_DEPTH),
        Err(FrameError::JsonNestingExceeded {
            depth: 65,
            max: DEFAULT_MAX_JSON_DEPTH
        })
    ));
    assert!(matches!(
        decode_cbor(&bomb, DEFAULT_MAX_JSON_DEPTH),
        Err(FrameError::JsonNestingExceeded {
            depth: 65,
            max: DEFAULT_MAX_JSON_DEPTH
        })
    ));

    // 3. Reject overlong non-canonical integers (RFC 8949 §4.2.1)
    for overlong in [
        vec![0x18, 0x00],                                     // 0 in 1-byte
        vec![0x18, 0x17],                                     // 23 in 1-byte
        vec![0x19, 0x00, 0xff],                               // 255 in 2-byte
        vec![0x1a, 0x00, 0x00, 0xff, 0xff],                   // 65535 in 4-byte
        vec![0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff], // u32::MAX in 8-byte
        vec![0x38, 0x05],                                     // -6 in 1-byte
        vec![0x78, 0x01, b'a'],                               // text len 1 in 1-byte
        vec![0x98, 0x01, 0x01],                               // array len 1 in 1-byte
        vec![0xb8, 0x00],                                     // map len 0 in 1-byte
    ] {
        assert!(
            matches!(check_cbor_depth(&overlong, 64), Err(FrameError::InvalidCbor(_))),
            "expected InvalidCbor for overlong {overlong:02x?}"
        );
        assert!(
            matches!(decode_cbor(&overlong, 64), Err(FrameError::InvalidCbor(_))),
            "expected InvalidCbor for overlong {overlong:02x?}"
        );
    }

    // 4. Reject indefinite-length items (additional info 31) and break stop code (0xff)
    for indef in [
        vec![0x5f, 0xff],                   // indefinite byte string
        vec![0x7f, 0xff],                   // indefinite text string
        vec![0x9f, 0x01, 0xff],             // indefinite array
        vec![0xbf, 0x61, b'a', 0x01, 0xff], // indefinite map
        vec![0xff],                         // standalone break
    ] {
        assert!(matches!(
            decode_cbor(&indef, 64),
            Err(FrameError::InvalidCbor(_))
        ));
    }

    // 5. Reject duplicate map keys & non-string map keys
    // {"a": 1, "a": 2}
    assert!(matches!(
        decode_cbor(&[0xa2, 0x61, b'a', 0x01, 0x61, b'a', 0x02], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // {1: 2} (integer map key)
    assert!(matches!(
        decode_cbor(&[0xa1, 0x01, 0x02], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // {h'61': 2} (byte-string map key)
    assert!(matches!(
        decode_cbor(&[0xa1, 0x41, b'a', 0x02], 64),
        Err(FrameError::InvalidCbor(_))
    ));

    // 6. Reject empty, truncated, trailing bytes, OOM lengths, invalid UTF-8, tags, undefined, NaN/Inf, <i64::MIN
    assert!(matches!(decode_cbor(&[], 64), Err(FrameError::InvalidCbor(_))));
    assert!(matches!(
        decode_cbor(&[0x01, 0x02], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    assert!(matches!(
        decode_cbor(&[0x62, b'a'], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // Huge array/map lengths must fail before allocation
    assert!(matches!(
        decode_cbor(&[0x9a, 0xff, 0xff, 0xff, 0xff, 0x01], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    assert!(matches!(
        decode_cbor(&[0xba, 0xff, 0xff, 0xff, 0xff, 0x01], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // Invalid UTF-8 text string
    assert!(matches!(
        decode_cbor(&[0x62, 0xff, 0xfe], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // Semantic tag (major 6)
    assert!(matches!(
        decode_cbor(&[0xc0, 0x61, b'a'], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // undefined (0xf7)
    assert!(matches!(
        decode_cbor(&[0xf7], 64),
        Err(FrameError::InvalidCbor(_))
    ));
    // NaN / +Inf / -Inf in f16, f32, f64
    for non_finite in [
        vec![0xf9, 0x7e, 0x00],
        vec![0xf9, 0x7c, 0x00],
        vec![0xf9, 0xfc, 0x00],
        vec![0xfa, 0x7f, 0xc0, 0x00, 0x00],
        vec![0xfa, 0x7f, 0x80, 0x00, 0x00],
        vec![0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        vec![0xfb, 0xff, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ] {
        assert!(matches!(
            decode_cbor(&non_finite, 64),
            Err(FrameError::InvalidCbor(_))
        ));
    }
    // Negative integer below i64::MIN (-1 - u64::MAX)
    assert!(matches!(
        decode_cbor(&[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 64),
        Err(FrameError::InvalidCbor(_))
    ));
}

#[test]
fn frame_codec_json_and_cbor_roundtrips_typed_frames_and_limits() {
    for encoding in [WireEncoding::Json, WireEncoding::Cbor] {
        let codec = FrameCodec::with_encoding(FrameLimits::default(), encoding);
        let header = json!({"op": "snapshot", "session_id": "s1", "version": 2});
        let payload = vec![0x00, 0xff, 0x80, 0x54, 0x49, 0x4e, 0x45, 0x01];

        let wire = codec.encode_frame(&header, &payload).unwrap();
        let decoded = codec.decode_frame_slice(&wire).unwrap();
        assert_eq!(decoded.header, header);
        assert_eq!(decoded.payload, payload);

        let mut cur = Cursor::new(wire);
        let read = codec.read_frame(&mut cur).unwrap();
        assert_eq!(read.header, header);
        assert_eq!(read.payload, payload);

        // Typed frame serialization
        let req = CheckReq {
            id: Some(json!(42)),
            source: "pub fn main() {}".to_string(),
            require_entrypoint: false,
            profile: Some(CapProfile::WOT_RO),
        };
        let mut typed_buf = Vec::new();
        codec.write_typed_frame(&mut typed_buf, &req, &payload).unwrap();
        let decoded_req_frame = codec.decode_frame_slice(&typed_buf).unwrap();
        let roundtrip: CheckReq = serde_json::from_value(decoded_req_frame.header).unwrap();
        assert_eq!(roundtrip, req);
        assert_eq!(decoded_req_frame.payload, payload);

        // Reject non-object header in typed encode
        let err = codec
            .encode_typed_frame(&vec![1, 2, 3], &[])
            .unwrap_err();
        assert!(matches!(err, FrameError::InvalidFrame(_)));
    }

    // Outgoing frame encoding skips redundant check_json_depth, while decoding enforces it.
    let mut deep = json!({"leaf": 1});
    for _ in 0..70 {
        deep = json!({"wrap": deep});
    }
    let json_codec = FrameCodec::default();
    let deep_wire = json_codec.encode_frame(&deep, &[]).unwrap();
    assert!(matches!(
        json_codec.decode_frame_slice(&deep_wire),
        Err(FrameError::JsonNestingExceeded { .. })
    ));

    // check_json_depth allows deep braces inside strings
    let brace_str = format!("{}{}", "{".repeat(200), "}".repeat(200));
    let header_str = json!({"op": "check", "source": brace_str});
    assert!(check_json_depth(header_str.to_string().as_bytes(), DEFAULT_MAX_JSON_DEPTH).is_ok());

    let raw_f = RawFrame::json(json!({"op": "check"}));
    assert_eq!(raw_f.op(), Some("check"));
    assert!(raw_f.payload.is_empty());
    let raw_bin = RawFrame::new(json!({"op": "snapshot"}), vec![1, 2, 3]);
    assert_eq!(raw_bin.op(), Some("snapshot"));
    assert_eq!(raw_bin.payload, vec![1, 2, 3]);

    // Limits (including > 4 MiB frame rejection before allocation)
    let mut evil_4mib = Vec::new();
    evil_4mib.extend_from_slice(&((DEFAULT_MAX_FRAME_BYTES as u32) + 1).to_be_bytes());
    evil_4mib.extend_from_slice(&2u32.to_be_bytes());
    assert!(matches!(
        json_codec.read_frame(&mut Cursor::new(&evil_4mib)),
        Err(FrameError::FrameTooLarge { len, max }) if len == DEFAULT_MAX_FRAME_BYTES + 1 && max == DEFAULT_MAX_FRAME_BYTES
    ));
    assert!(matches!(
        json_codec.decode_frame_slice(&evil_4mib),
        Err(FrameError::FrameTooLarge { len, max }) if len == DEFAULT_MAX_FRAME_BYTES + 1 && max == DEFAULT_MAX_FRAME_BYTES
    ));

    let chunk_err = json_codec
        .encode_frame(&json!({"op": "chunk", "stream": true}), &vec![b'x'; DEFAULT_MAX_CHUNK_BYTES + 1])
        .unwrap();
    assert!(matches!(
        json_codec.read_chunk_frame(&mut Cursor::new(&chunk_err)),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        json_codec.read_frame(&mut Cursor::new(&chunk_err)),
        Err(FrameError::ChunkTooLarge { .. })
    ));
}

#[test]
fn frame_codec_handshakes_json_cbor_ping_and_rejections() {
    // 1. JSON fallback handshake (vsn: 1)
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let srv_handle = thread::spawn(move || {
        let mut srv_codec = FrameCodec::default();
        srv_codec.server_handshake(&mut s_r, &mut s_w)?;
        assert_eq!(srv_codec.encoding, WireEncoding::Json);
        let f = srv_codec.read_frame(&mut s_r)?;
        srv_codec.write_frame(&mut s_w, &json!({"op": "pong", "echo": f.header["v"]}), &f.payload)
    });

    let cli_codec = FrameCodec::default();
    let welcome = cli_codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    assert_eq!(welcome["op"], "welcome");
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION_JSON);
    assert_eq!(welcome["protocol"], PROTOCOL_NAME);
    assert_eq!(welcome["encoding"], "json");
    cli_codec
        .write_frame(&mut c_w, &json!({"op": "ping", "v": 7}), b"raw")
        .unwrap();
    let pong = cli_codec.read_frame(&mut c_r).unwrap();
    assert_eq!(pong.header["echo"], 7);
    assert_eq!(pong.payload, b"raw");
    drop(c_w);
    drop(c_r);
    srv_handle.join().unwrap().unwrap();

    // 2. Primary CBOR handshake (vsn: 2)
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let srv_handle = thread::spawn(move || {
        let mut srv_codec = FrameCodec::default();
        let enc = srv_codec.server_handshake_negotiate(&mut s_r, &mut s_w)?;
        assert_eq!(enc, WireEncoding::Cbor);
        assert_eq!(srv_codec.encoding, WireEncoding::Cbor);
        let f = srv_codec.read_frame(&mut s_r)?;
        srv_codec.write_frame(&mut s_w, &json!({"op": "ok", "n": f.header["n"]}), &f.payload)
    });

    let mut cli_codec = FrameCodec::default();
    let welcome = cli_codec
        .client_handshake_with_encoding(&mut c_r, &mut c_w, WireEncoding::Cbor)
        .unwrap();
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION);
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION_CBOR);
    assert_eq!(welcome["encoding"], "cbor");
    assert_eq!(cli_codec.encoding, WireEncoding::Cbor);
    cli_codec
        .write_frame(&mut c_w, &json!({"op": "req", "n": u64::MAX}), &[1, 2, 3])
        .unwrap();
    let reply = cli_codec.read_frame(&mut c_r).unwrap();
    assert_eq!(reply.header["op"], "ok");
    assert_eq!(reply.header["n"], json!(u64::MAX));
    assert_eq!(reply.payload, &[1, 2, 3]);
    drop(c_w);
    drop(c_r);
    srv_handle.join().unwrap().unwrap();

    // 3. `ping` -> `pong` handshake initiation in CBOR (vsn: 2, with id) and JSON (vsn: 1)
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let srv_handle = thread::spawn(move || {
        let mut srv_codec = FrameCodec::default();
        let enc = srv_codec.server_handshake_negotiate(&mut s_r, &mut s_w)?;
        assert_eq!(enc, WireEncoding::Cbor);
        let f = srv_codec.read_frame(&mut s_r)?;
        srv_codec.write_frame(&mut s_w, &json!({"op": "echo", "v": f.header["v"]}), &[])
    });
    let cbor_codec = FrameCodec::with_encoding(FrameLimits::default(), WireEncoding::Cbor);
    cbor_codec
        .write_frame(&mut c_w, &json!({"op": "ping", "vsn": 2, "id": "p-1"}), &[])
        .unwrap();
    let pong_hs = cbor_codec.read_frame(&mut c_r).unwrap();
    assert_eq!(pong_hs.op(), Some("pong"));
    assert_eq!(pong_hs.header["vsn"], 2);
    assert_eq!(pong_hs.header["protocol"], PROTOCOL_NAME);
    assert_eq!(pong_hs.header["encoding"], "cbor");
    assert_eq!(pong_hs.header["id"], "p-1");
    cbor_codec.write_frame(&mut c_w, &json!({"v": 99}), &[]).unwrap();
    assert_eq!(cbor_codec.read_frame(&mut c_r).unwrap().header["v"], 99);
    drop(c_w);
    drop(c_r);
    srv_handle.join().unwrap().unwrap();

    // 3b. Cross-encoding handshake: JSON hello upgrading to CBOR (vsn: 2), and CBOR ping without vsn
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let srv_handle = thread::spawn(move || {
        let mut srv_codec = FrameCodec::default();
        let enc = srv_codec.server_handshake_negotiate(&mut s_r, &mut s_w)?;
        assert_eq!(enc, WireEncoding::Cbor);
        let f = srv_codec.read_frame(&mut s_r)?;
        srv_codec.write_frame(&mut s_w, &json!({"op": "ok", "x": f.header["x"]}), &[])
    });
    let json_cli = FrameCodec::default();
    json_cli
        .write_frame(&mut c_w, &json!({"op": "hello", "vsn": 2}), &[])
        .unwrap();
    let json_welcome = json_cli.read_frame(&mut c_r).unwrap();
    assert_eq!(json_welcome.op(), Some("welcome"));
    assert_eq!(json_welcome.header["vsn"], 2);
    assert_eq!(json_welcome.header["encoding"], "cbor");
    let cbor_after = FrameCodec::with_encoding(FrameLimits::default(), WireEncoding::Cbor);
    cbor_after.write_frame(&mut c_w, &json!({"x": 123}), &[]).unwrap();
    assert_eq!(cbor_after.read_frame(&mut c_r).unwrap().header["x"], 123);
    drop(c_w);
    drop(c_r);
    srv_handle.join().unwrap().unwrap();

    let mut bare_ping_r = Cursor::new(
        cbor_codec
            .encode_frame(&json!({"op": "ping"}), &[])
            .unwrap(),
    );
    let mut bare_ping_w = Vec::new();
    let mut srv_codec = FrameCodec::default();
    let enc = srv_codec
        .server_handshake_negotiate(&mut bare_ping_r, &mut bare_ping_w)
        .unwrap();
    assert_eq!(enc, WireEncoding::Cbor);
    let pong_bare = cbor_codec.decode_frame_slice(&bare_ping_w).unwrap();
    assert_eq!(pong_bare.op(), Some("pong"));
    assert_eq!(pong_bare.header["vsn"], 2);
    assert_eq!(pong_bare.header["encoding"], "cbor");

    // 4. Handshake rejections
    let json_codec = FrameCodec::default();
    let bad_hellos = [
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1}), b"extra")
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "not_hello", "vsn": 1}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 99}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1, "encoding": "etf"}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 2, "encoding": "xml"}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1, "encoding": 123}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1, "encoding": null}), &[])
            .unwrap(),
    ];
    for wire in bad_hellos {
        let mut srv_codec = FrameCodec::default();
        let mut r = Cursor::new(wire);
        let mut w = Vec::new();
        let err = srv_codec.server_handshake(&mut r, &mut w).unwrap_err();
        assert!(matches!(err, FrameError::HandshakeFailed(_)), "got {err:?}");
    }

    // Client expecting CBOR rejects welcome with "json"
    let bad_welcome = cbor_codec
        .encode_frame(
            &json!({"op": "welcome", "vsn": 2, "protocol": "eh-tine", "encoding": "json"}),
            &[],
        )
        .unwrap();
    let mut cli_codec = FrameCodec::default();
    let mut r = Cursor::new(bad_welcome);
    let mut w = Vec::new();
    let err = cli_codec
        .client_handshake_with_encoding(&mut r, &mut w, WireEncoding::Cbor)
        .unwrap_err();
    assert!(matches!(err, FrameError::HandshakeFailed(_)));
    assert_eq!(cli_codec.encoding, WireEncoding::Json);
}

#[test]
fn vc_grant_config_custom_protected_paths_attenuation_and_authorize() {
    let def = VcGrantConfig::default();
    assert_eq!(def.protected_paths, default_protected_vc_paths());

    // Deserializing without `protected_paths` populates defaults
    let deserialized: VcGrantConfig = serde_json::from_value(json!({
        "repos": ["billing"],
        "ro": ["src"],
        "rw": ["src/fix"]
    }))
    .unwrap();
    assert_eq!(deserialized.protected_paths, default_protected_vc_paths());

    // Custom protected_paths e.g. `[".git"]` blocks `.git/...` and allows `.wot/...`
    let git_grant: VcGrantConfig = serde_json::from_value(json!({
        "repos": ["repo1"],
        "ro": ["."],
        "rw": ["."],
        "protected_paths": [".git"]
    }))
    .unwrap();
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({"repo": "repo1", "edits": [{"path": ".git/config"}]})
            )
            .is_err()
    );
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({"repo": "repo1", "edits": [{"path": "sub/.git/hooks/pre-commit"}]})
            )
            .is_err()
    );
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({"repo": "repo1", "edits": [{"path": ".wot/notes.md"}]})
            )
            .is_ok()
    );

    // Attenuation unions parent and child protected_paths and prevents widening into either
    let child_ok = git_grant
        .attenuate(&VcGrantConfig {
            repos: vec![],
            ro: vec!["src".into()],
            rw: vec!["src/fix".into()],
            deny: vec!["src/fix/secret".into()],
            protected_paths: vec!["OWNERS".into()],
        })
        .unwrap();
    assert_eq!(child_ok.protected_paths, vec![".git", "OWNERS"]);
    assert!(
        child_ok
            .authorize("commit", &json!({"repo": "repo1", "edits": [{"path": "src/fix/.git/x"}]}))
            .is_err()
    );
    assert!(
        child_ok
            .authorize("commit", &json!({"repo": "repo1", "edits": [{"path": "src/fix/OWNERS"}]}))
            .is_err()
    );

    // Other VcGrantConfig::authorize branches
    assert!(git_grant.authorize("repo", &json!({"repo": "repo1"})).is_ok());
    assert!(git_grant.authorize("repo", &json!({"repo": "other"})).is_err());
    assert!(git_grant.authorize("at", &json!({"repo": "repo1"})).is_ok());
    assert!(git_grant.authorize("read", &json!({"repo": "repo1", "path": "src/lib.rs"})).is_ok());
    assert!(git_grant.authorize("log", &json!({"repo": "repo1", "root": "."})).is_ok());
    assert!(git_grant.authorize("search", &json!({"repo": "repo1", "paths": ["src/a.rs"]})).is_ok());
    assert!(git_grant.authorize("diff", &json!({"repo": "repo1", "root": "src"})).is_ok());
    assert!(git_grant.authorize("status", &json!({"repo": "repo1", "root": "."})).is_ok());
    assert!(git_grant.authorize("submit", &json!({"repo": "repo1", "root": "src"})).is_ok());
    assert!(git_grant.authorize("submit", &json!({"repo": "repo1", "root": ".", "writable": false})).is_err());
    assert!(git_grant.authorize("bogus", &json!({"repo": "repo1"})).is_err());

    // Missing or non-string `repo` is rejected when grant `repos` is non-empty
    assert!(git_grant.authorize("read", &json!({"path": "src/lib.rs"})).is_err());
    assert!(git_grant.authorize("read", &json!({"repo": null, "path": "src/lib.rs"})).is_err());
    assert!(git_grant.authorize("read", &json!({"repo": 123, "path": "src/lib.rs"})).is_err());
    assert!(git_grant.authorize("at", &json!({})).is_err());

    // Empty `repos` allows omitting `repo`
    let any_repo_grant = VcGrantConfig {
        repos: vec![],
        ro: vec!["src".into()],
        rw: vec![],
        deny: vec![],
        protected_paths: default_protected_vc_paths(),
    };
    assert!(any_repo_grant.authorize("read", &json!({"path": "src/lib.rs"})).is_ok());

    // Child cannot grant write access to parent's protected path or its own protected path
    assert!(
        git_grant
            .attenuate(&VcGrantConfig {
                rw: vec!["src/.git".into()],
                protected_paths: vec![],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        git_grant
            .attenuate(&VcGrantConfig {
                rw: vec!["src/OWNERS".into()],
                protected_paths: vec!["OWNERS".into()],
                ..Default::default()
            })
            .is_err()
    );
}

#[test]
fn grant_config_effective_profile_and_protocol_request_defaults() {
    let default_grant = GrantConfig::default();
    assert_eq!(default_grant.effective_profile(), CapProfile::WOT);

    let with_repo = GrantConfig {
        repo_dir: Some(PathBuf::from("/tmp/repo")),
        ..Default::default()
    };
    assert_eq!(with_repo.effective_profile(), CapProfile::ALL);

    let restricted = GrantConfig {
        profile: Some(CapProfile::WOT_RO),
        repo_dir: Some(PathBuf::from("/tmp/repo")),
        allow_vc: true,
        allow_agents: false,
        allow_judge: false,
        allow_transcript: false,
        allow_clock: false,
        allow_rand: false,
        ..Default::default()
    };
    let eff = restricted.effective_profile();
    assert!(eff.has(CapProfile::VC));
    assert!(!eff.allows_vc_write());
    assert!(eff.has(CapProfile::REPO));
    assert!(!eff.has(CapProfile::AGENTS));
    assert!(!eff.has(CapProfile::JUDGE));
    assert!(!eff.has(CapProfile::TRANSCRIPT));
    assert!(!eff.has(CapProfile::CLOCK));
    assert!(!eff.has(CapProfile::RAND));

    let no_vc = GrantConfig {
        allow_vc: false,
        ..Default::default()
    };
    assert!(!no_vc.effective_profile().has(CapProfile::VC));
    assert!(!no_vc.effective_profile().has(CapProfile::VC_WRITE));

    // OverlayGrantConfig & HostLimits defaults
    let ov = OverlayGrantConfig::default();
    assert_eq!(ov.base_dir, None);
    assert_eq!(ov.max_bytes, DEFAULT_MAX_OVERLAY_BYTES);
    assert_eq!(ov.max_entries, DEFAULT_MAX_OVERLAY_ENTRIES);
    assert!(ov.verify_base_hash);

    let lim = HostLimits::default();
    assert_eq!(lim.max_fuel, 100_000_000);
    assert_eq!(lim.max_memory_bytes, 64 * 1024 * 1024);
    assert_eq!(lim.max_recursion_depth, 512);
    assert_eq!(lim.max_output_bytes, 4 * 1024 * 1024);
    assert_eq!(lim.default_max_host_calls, 10_000);
    assert!(lim.max_host_calls_per_cap.is_empty());
    assert_eq!(lim.max_time_ms, None);

    // Request deserialization defaults & optional source/bytecode fields
    let start_req: StartReq = serde_json::from_value(json!({
        "session_id": "s-1",
        "bytecode_hash": "blake3:abc",
        "bytecode_in_payload": true,
        "record_replay_log": false
    }))
    .unwrap();
    assert_eq!(start_req.session_id, "s-1");
    assert_eq!(start_req.source, None);
    assert_eq!(start_req.bytecode_hash.as_deref(), Some("blake3:abc"));
    assert!(start_req.bytecode_in_payload);
    assert_eq!(start_req.clock_seed, DEFAULT_CLOCK_SEED);
    assert_eq!(start_req.rand_seed, DEFAULT_RAND_SEED);
    assert!(start_req.require_entrypoint);
    assert_eq!(start_req.record_replay_log, Some(false));

    let restore_req: RestoreReq = serde_json::from_value(json!({
        "session_id": "s-2",
        "bytecode_hash": "blake3:def",
        "bytecode_len": 1024,
        "replay_log": { "records": [] },
        "record_replay_log": true,
        "work_overlay": {
            "version": OVERLAY_MANIFEST_VERSION,
            "base_tree_hash": "blake3:000",
            "total_bytes": 5,
            "entries": {
                "a.txt": { "kind": "file", "hash": "blake3:111", "len": 5 },
                "dir": { "kind": "dir" },
                "old.txt": { "kind": "tombstone" }
            }
        }
    }))
    .unwrap();
    assert_eq!(restore_req.source, None);
    assert_eq!(restore_req.bytecode_hash.as_deref(), Some("blake3:def"));
    assert_eq!(restore_req.bytecode_len, Some(1024));
    assert_eq!(restore_req.record_replay_log, Some(true));
    assert!(restore_req.allow_migrate);
    let manifest = restore_req.work_overlay.unwrap();
    assert_eq!(manifest.entries.len(), 3);
    assert_eq!(
        manifest.entries.get("dir"),
        Some(&OverlayEntry::Dir)
    );

    // Other protocol structs smoke test
    let _diag = CheckDiagnostic {
        severity: "error".into(),
        code: "T0001".into(),
        message: "msg".into(),
        span: Some(tine_proto::protocol::DiagnosticSpan {
            start: 0,
            end: 1,
            start_line: 1,
            start_col: 1,
            end_line: 1,
            end_col: 2,
        }),
        line: 1,
        col: 1,
        snippet: "x".into(),
        help: None,
        suggestion: None,
    };
    let resume: ResumeReq = serde_json::from_value(json!({
        "session_id": "s-1",
        "reply": { "ok": true, "value": 1 }
    }))
    .unwrap();
    assert_eq!(
        resume.reply,
        ResumeReplyMsg {
            ok: true,
            value: Some(json!(1)),
            error: None,
        }
    );
    let _sid: SessionIdReq = serde_json::from_value(json!({ "session_id": "s-1" })).unwrap();
    let _commit = OverlayCommitReq {
        manifest: OverlayManifest {
            version: OVERLAY_MANIFEST_VERSION,
            base_tree_hash: "blake3:00".into(),
            total_bytes: 0,
            entries: BTreeMap::new(),
        },
        target_dir: PathBuf::from("/tmp/out"),
        allow_vcs_metadata: false,
    };
    let _mod_reply: ModuleReplyMsg =
        serde_json::from_value(json!({ "name": "helper", "found": false })).unwrap();
}

fn raw_packet_frame(header_bytes: &[u8], payload: &[u8]) -> Vec<u8> {
    let body_len = 4 + header_bytes.len() + payload.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(header_bytes);
    out.extend_from_slice(payload);
    out
}

#[test]
fn frame_error_partitioning_is_fatal_wire_kind_and_stream_recovery() {
    // 1. Exhaustive classification of is_fatal() and wire_kind()
    let fatal_cases = [
        (FrameError::Io("reset".into()), "framing_error"),
        (FrameError::UnexpectedEof, "framing_error"),
        (FrameError::InvalidFrame("short".into()), "framing_error"),
        (
            FrameError::FrameTooLarge { len: 100, max: 50 },
            "frame_too_large",
        ),
        (FrameError::HandshakeFailed("bad vsn".into()), "framing_error"),
    ];
    for (err, expected_kind) in fatal_cases {
        assert!(err.is_fatal(), "expected fatal: {err:?}");
        assert_eq!(err.wire_kind(), expected_kind);
    }

    let recoverable_cases = [
        (FrameError::InvalidJson("eof".into()), "invalid_json"),
        (FrameError::InvalidCbor("bad cbor".into()), "invalid_cbor"),
        (
            FrameError::JsonNestingExceeded { depth: 65, max: 64 },
            "invalid_request",
        ),
        (FrameError::InvalidHeader("array".into()), "invalid_request"),
        (
            FrameError::ChunkTooLarge { len: 2048, max: 1024 },
            "invalid_request",
        ),
    ];
    for (err, expected_kind) in recoverable_cases {
        assert!(!err.is_fatal(), "expected recoverable: {err:?}");
        assert_eq!(err.wire_kind(), expected_kind);
    }

    // 2. Partitioned JSON stream: valid -> invalid_json -> depth bomb (with ids) ->
    //    non-object header -> header_len > body -> chunk too large (with ids) -> valid -> EOF
    let limits = FrameLimits {
        max_frame_bytes: 8192,
        max_chunk_bytes: 256,
        max_json_depth: 4,
    };
    let json_codec = FrameCodec::new(limits);

    let mut stream = Vec::new();
    let f_ok1 = json_codec
        .encode_frame(&json!({"op": "check", "id": 1, "source": "fn a() {}"}), &[])
        .unwrap();
    stream.extend_from_slice(&f_ok1);

    // Invalid JSON with id + session_id prefix intact
    stream.extend_from_slice(&raw_packet_frame(
        br#"{"id": "req-2", "session_id": "s-2", "broken": "#,
        &[],
    ));

    // Depth bomb (depth 5 > max 4) with nested skip before session_id + id
    stream.extend_from_slice(&raw_packet_frame(
        br#"{"meta":{"x":1},"session_id":"s-3","id":3,"bomb":[[[[[]]]]]}"#,
        &[],
    ));

    // Non-object JSON header
    stream.extend_from_slice(&raw_packet_frame(br#"[1, 2, 3]"#, &[]));

    // header_len > body.len() (claims header_len = 500 inside a 12-byte body)
    let mut bad_hlen = Vec::new();
    bad_hlen.extend_from_slice(&12u32.to_be_bytes());
    bad_hlen.extend_from_slice(&500u32.to_be_bytes());
    bad_hlen.extend_from_slice(b"12345678");
    stream.extend_from_slice(&bad_hlen);

    // Chunk too large with id + session_id
    stream.extend_from_slice(
        &json_codec
            .encode_frame(
                &json!({"op": "chunk", "stream": true, "id": 5, "session_id": "s-5"}),
                &vec![b'a'; 300],
            )
            .unwrap(),
    );

    // Trailing healthy frame proves stream framing stayed 100% aligned!
    let f_ok2 = json_codec
        .encode_frame(&json!({"op": "stop", "session_id": "s-ok"}), b"tail")
        .unwrap();
    stream.extend_from_slice(&f_ok2);

    let mut cur = Cursor::new(stream);
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::Frame(f) => assert_eq!(f.header["id"], 1),
        other => panic!("expected frame 1, got {other:?}"),
    }
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::InvalidJson(_)));
            assert!(!rec.error.is_fatal());
            assert_eq!(rec.error.wire_kind(), "invalid_json");
            assert_eq!(rec.id, Some(json!("req-2")));
            assert_eq!(rec.session_id.as_deref(), Some("s-2"));
            let hdr = rec.to_error_header();
            assert_eq!(hdr["op"], "error");
            assert_eq!(hdr["kind"], "invalid_json");
            assert_eq!(hdr["id"], "req-2");
            assert_eq!(hdr["session_id"], "s-2");
        }
        other => panic!("expected recoverable invalid_json, got {other:?}"),
    }
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::JsonNestingExceeded { .. }));
            assert_eq!(rec.error.wire_kind(), "invalid_request");
            assert_eq!(rec.id, Some(json!(3)));
            assert_eq!(rec.session_id.as_deref(), Some("s-3"));
        }
        other => panic!("expected recoverable depth error, got {other:?}"),
    }
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::InvalidHeader(_)));
            assert_eq!(rec.error.wire_kind(), "invalid_request");
            assert_eq!(rec.id, None);
            assert_eq!(rec.session_id, None);
        }
        other => panic!("expected recoverable non-object header, got {other:?}"),
    }
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::InvalidHeader(_)));
            assert_eq!(rec.error.wire_kind(), "invalid_request");
        }
        other => panic!("expected recoverable header_len overflow, got {other:?}"),
    }
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::ChunkTooLarge { .. }));
            assert_eq!(rec.error.wire_kind(), "invalid_request");
            assert_eq!(rec.id, Some(json!(5)));
            assert_eq!(rec.session_id.as_deref(), Some("s-5"));
        }
        other => panic!("expected recoverable chunk error, got {other:?}"),
    }
    match json_codec.read_frame_partitioned(&mut cur).unwrap() {
        ReadFrameOutcome::Frame(f) => {
            assert_eq!(f.op(), Some("stop"));
            assert_eq!(f.header["session_id"], "s-ok");
            assert_eq!(f.payload, b"tail");
        }
        other => panic!("expected trailing valid frame, got {other:?}"),
    }
    assert_eq!(
        json_codec.read_frame_partitioned(&mut cur).unwrap(),
        ReadFrameOutcome::Eof
    );

    // 3. Partitioned CBOR stream: valid -> InvalidCbor (indefinite) -> depth bomb (with ids) -> non-map CBOR -> valid -> EOF
    let cbor_codec = FrameCodec::with_encoding(limits, WireEncoding::Cbor);
    let mut cbor_stream = Vec::new();
    cbor_stream.extend_from_slice(
        &cbor_codec
            .encode_frame(&json!({"op": "check", "id": "cbor-1"}), &[])
            .unwrap(),
    );
    cbor_stream.extend_from_slice(&raw_packet_frame(&[0x9f, 0x01, 0xff], &[])); // indefinite CBOR array
    cbor_stream.extend_from_slice(&raw_packet_frame(
        &cbor_codec
            .encode_frame(
                &json!({"session_id": "cs-3", "id": 3, "bomb": [[[[[]]]]]}),
                &[],
            )
            .unwrap()[8..],
        &[],
    ));
    cbor_stream.extend_from_slice(&raw_packet_frame(&[0x18, 42], &[])); // CBOR integer 42 (not a map)
    cbor_stream.extend_from_slice(
        &cbor_codec
            .encode_frame(&json!({"op": "stop", "session_id": "cbor-s"}), &[])
            .unwrap(),
    );

    let mut cbor_cur = Cursor::new(cbor_stream);
    assert!(matches!(
        cbor_codec.read_frame_partitioned(&mut cbor_cur).unwrap(),
        ReadFrameOutcome::Frame(_)
    ));
    match cbor_codec.read_frame_partitioned(&mut cbor_cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::InvalidCbor(_)));
            assert!(!rec.error.is_fatal());
            assert_eq!(rec.error.wire_kind(), "invalid_cbor");
        }
        other => panic!("expected recoverable invalid_cbor, got {other:?}"),
    }
    match cbor_codec.read_frame_partitioned(&mut cbor_cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::JsonNestingExceeded { .. }));
            assert!(!rec.error.is_fatal());
            assert_eq!(rec.error.wire_kind(), "invalid_request");
            assert_eq!(rec.id, Some(json!(3)));
            assert_eq!(rec.session_id.as_deref(), Some("cs-3"));
        }
        other => panic!("expected recoverable depth error, got {other:?}"),
    }
    match cbor_codec.read_frame_partitioned(&mut cbor_cur).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::InvalidHeader(_)));
            assert!(!rec.error.is_fatal());
            assert_eq!(rec.error.wire_kind(), "invalid_request");
        }
        other => panic!("expected recoverable non-map CBOR header, got {other:?}"),
    }
    match cbor_codec.read_frame_partitioned(&mut cbor_cur).unwrap() {
        ReadFrameOutcome::Frame(f) => assert_eq!(f.header["session_id"], "cbor-s"),
        other => panic!("expected trailing CBOR frame, got {other:?}"),
    }
    assert_eq!(
        cbor_codec.read_frame_partitioned(&mut cbor_cur).unwrap(),
        ReadFrameOutcome::Eof
    );

    // 4. Fatal pre-body errors
    let err_small = json_codec
        .read_frame_partitioned(&mut Cursor::new(3u32.to_be_bytes()))
        .unwrap_err();
    assert!(err_small.is_fatal());
    assert!(matches!(err_small, FrameError::InvalidFrame(_)));

    let err_big = json_codec
        .read_frame_partitioned(&mut Cursor::new(9000u32.to_be_bytes()))
        .unwrap_err();
    assert!(err_big.is_fatal());
    assert!(matches!(err_big, FrameError::FrameTooLarge { .. }));

    let mut trunc_body = Vec::new();
    trunc_body.extend_from_slice(&20u32.to_be_bytes());
    trunc_body.extend_from_slice(b"short");
    let err_eof = json_codec
        .read_frame_partitioned(&mut Cursor::new(trunc_body))
        .unwrap_err();
    assert!(err_eof.is_fatal());
    assert!(matches!(err_eof, FrameError::UnexpectedEof));
}

#[test]
fn fs_grant_config_normalization_matching_and_attenuation() {
    // 1. Normalization
    assert_eq!(FsGrantConfig::normalize_rule("").unwrap(), "");
    assert_eq!(FsGrantConfig::normalize_rule(".").unwrap(), "");
    assert_eq!(FsGrantConfig::normalize_rule("./").unwrap(), "");
    assert_eq!(FsGrantConfig::normalize_rule("././").unwrap(), "");
    assert_eq!(FsGrantConfig::normalize_rule("./docs/").unwrap(), "docs");
    assert_eq!(
        FsGrantConfig::normalize_rule("src//secret/./*.key/").unwrap(),
        "src/secret/*.key"
    );
    assert_eq!(
        FsGrantConfig::normalize_rule("fixtures/*/[ab]?.json").unwrap(),
        "fixtures/*/[ab]?.json"
    );

    for bad in [
        "..",
        "../outside",
        "src/../secret",
        "/etc/passwd",
        r"src\secret",
        "src\0secret",
        "C:foo",
    ] {
        assert!(
            FsGrantConfig::normalize_rule(bad).is_err(),
            "must reject invalid rule `{bad}`"
        );
    }

    // Invalid glob syntax fails compile() / validate()
    let bad_glob = FsGrantConfig {
        ro: vec!["src/[unclosed".into()],
        ..Default::default()
    };
    assert!(bad_glob.validate().is_err());

    // 2. CompiledFsGrant ro / rw / deny semantics (with strict literal_separator(true))
    let grant = FsGrantConfig {
        ro: vec!["./docs/".into(), "src/*.rs".into()],
        rw: vec!["work/out".into()],
        deny: vec![
            "docs/private".into(),
            "**/*.secret".into(),
            "work/out/locked/**".into(),
        ],
    };
    let compiled = grant.compile().unwrap();
    assert!(!compiled.is_unrestricted());
    assert!(compiled.allows_read("docs/guide.md"));
    assert!(!compiled.allows_write("docs/guide.md"));
    assert!(compiled.allows_read("src/main.rs"));
    assert!(!compiled.allows_read("src/nested/main.rs"));
    assert!(!compiled.allows_read("src/readme.txt"));
    assert!(compiled.allows_read("work/out/res.txt"));
    assert!(compiled.allows_write("work/out/res.txt"));
    // Boundary safety (`docs2` != `docs`)
    assert!(!compiled.allows_read("docs2/guide.md"));
    assert!(!compiled.allows_write("work/out2/res.txt"));
    // `deny` wins over both `ro` and `rw`
    assert!(!compiled.allows_read("docs/private/key.txt"));
    assert!(!compiled.allows_read("docs/a.secret"));
    assert!(!compiled.allows_write("work/out/a.secret"));
    assert!(!compiled.allows_read("work/out/locked/x.txt"));
    assert!(!compiled.allows_write("work/out/locked/x.txt"));
    // `subdir` rules: `src/*.rs` allows `src` and rejects `src/nested`; denied subtrees blocked
    assert!(compiled.allows_subdir(""));
    assert!(compiled.allows_subdir("docs"));
    assert!(compiled.allows_subdir("src"));
    assert!(!compiled.allows_subdir("src/nested"));
    assert!(!compiled.allows_subdir("other"));
    assert!(!compiled.allows_subdir("docs/private"));
    assert!(!compiled.allows_subdir("work/out/locked"));
    assert!(!compiled.allows_write_in_subtree("docs"));
    assert!(compiled.allows_write_in_subtree("work"));
    assert!(compiled.allows_write_in_subtree("work/out"));
    assert!(!compiled.allows_write_in_subtree("work/out/locked"));

    // Deny-only filter (empty ro and rw) permits everything not in deny
    let deny_only = FsGrantConfig {
        ro: vec![],
        rw: vec![],
        deny: vec!["secrets".into(), "**/*.key".into()],
    }
    .compile()
    .unwrap();
    assert!(deny_only.is_unrestricted());
    assert!(deny_only.allows_read("any/file.txt"));
    assert!(deny_only.allows_write("any/file.txt"));
    assert!(!deny_only.allows_read("secrets/a.txt"));
    assert!(!deny_only.allows_write("sub/tls.key"));
    assert!(!deny_only.allows_write("tls.key"));

    // 3. Monotonic attenuation
    let parent = FsGrantConfig {
        ro: vec!["docs".into(), "src/**".into()],
        rw: vec!["work/out".into(), "src/fixes".into()],
        deny: vec!["docs/private".into(), "**/*.secret".into()],
    };

    // Valid narrowing: child ro covered by parent ro/rw, child rw covered by parent rw, deny unioned
    let narrowed = parent
        .attenuate(&FsGrantConfig {
            ro: vec!["./docs/public/".into(), "src/fixes".into(), "src/sub/*.rs".into()],
            rw: vec!["work/out/sub".into()],
            deny: vec!["src/fixes/keepout".into()],
        })
        .unwrap();
    assert_eq!(
        narrowed.ro,
        vec!["docs/public", "src/fixes", "src/sub/*.rs"]
    );
    assert_eq!(narrowed.rw, vec!["work/out/sub"]);
    assert_eq!(
        narrowed.deny,
        vec!["docs/private", "**/*.secret", "src/fixes/keepout"]
    );

    // Adding only deny preserves parent's ro/rw (never widens to empty=unrestricted!)
    let deny_added = parent
        .attenuate(&FsGrantConfig {
            deny: vec!["docs/internal".into()],
            ..Default::default()
        })
        .unwrap();
    assert_eq!(deny_added.ro, vec!["docs", "src/**"]);
    assert_eq!(deny_added.rw, vec!["work/out", "src/fixes"]);
    assert_eq!(
        deny_added.deny,
        vec!["docs/private", "**/*.secret", "docs/internal"]
    );

    // Deny-only parent allows child to narrow into specific ro/rw (excluding denied paths)
    let from_deny_only = FsGrantConfig {
        ro: vec![],
        rw: vec![],
        deny: vec!["secrets".into()],
    }
    .attenuate(&FsGrantConfig {
        ro: vec!["docs".into()],
        rw: vec!["work".into()],
        deny: vec![],
    })
    .unwrap();
    assert_eq!(from_deny_only.ro, vec!["docs"]);
    assert_eq!(from_deny_only.rw, vec!["work"]);
    assert_eq!(from_deny_only.deny, vec!["secrets"]);

    // Reject widening ro outside parent ro/rw
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                ro: vec!["other".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                ro: vec![".".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                ro: vec!["docs2".into()],
                ..Default::default()
            })
            .is_err()
    );

    // Reject widening rw into parent ro-only or outside rw
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                rw: vec!["docs".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                rw: vec!["work".into()],
                ..Default::default()
            })
            .is_err()
    );

    // Non-empty ro + empty rw forbids child rw!
    let ro_only_parent = FsGrantConfig {
        ro: vec!["docs".into()],
        rw: vec![],
        deny: vec![],
    };
    assert!(
        ro_only_parent
            .attenuate(&FsGrantConfig {
                rw: vec!["docs".into()],
                ..Default::default()
            })
            .is_err()
    );

    // Reject child ro/rw hitting parent deny (prefix or glob)
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                ro: vec!["docs/private".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                ro: vec!["docs/private/key.txt".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                ro: vec!["docs/a.secret".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&FsGrantConfig {
                rw: vec!["work/out/a.secret".into()],
                ..Default::default()
            })
            .is_err()
    );
}

#[test]
fn grant_structs_ignore_unknown_forward_compatible_metadata_keys() {
    let start_req: StartReq = serde_json::from_value(json!({
        "session_id": "s-meta",
        "source": "use tine_std::prelude::*; pub async fn run(_cx: Cx) -> Result<()> { Ok(()) }",
        "extra_top_level": { "v": 1 },
        "grant": {
            "profile": "wot",
            "host_extra_tag": "v1",
            "metadata": { "tenant": "acme" },
            "fs": {
                "ro": ["src"],
                "rw": ["work/out"],
                "deny": ["src/secret.txt"],
                "unknown_meta": 123
            },
            "vc": {
                "repos": ["billing"],
                "ro": ["src"],
                "vc_meta": true
            },
            "work_overlay": {
                "max_bytes": 1024,
                "overlay_meta": "extra"
            }
        },
        "limits": {
            "max_fuel": 50000,
            "future_limit_key": 99
        }
    }))
    .unwrap();

    let fs = start_req.grant.fs.as_ref().expect("grant.fs parsed");
    assert_eq!(fs.ro, vec!["src"]);
    assert_eq!(fs.rw, vec!["work/out"]);
    assert_eq!(fs.deny, vec!["src/secret.txt"]);
    assert_eq!(start_req.grant.effective_profile(), CapProfile::WOT);

    let restore_req: RestoreReq = serde_json::from_value(json!({
        "session_id": "s-meta-restore",
        "grant": {
            "profile": "local",
            "unknown_grant_tag": "xyz",
            "fs": {
                "ro": ["fixtures"],
                "deny": ["fixtures/hidden"],
                "nested_unknown": [1, 2, 3]
            }
        }
    }))
    .unwrap();
    let r_fs = restore_req.grant.fs.as_ref().expect("restore grant.fs parsed");
    assert_eq!(r_fs.ro, vec!["fixtures"]);
    assert_eq!(r_fs.deny, vec!["fixtures/hidden"]);
}

#[test]
fn check_diagnostic_span_and_defaults_round_trip() {
    let legacy: CheckDiagnostic = serde_json::from_value(json!({
        "code": "T0005",
        "message": "forbidden path",
        "line": 3,
        "col": 5,
        "snippet": "std::fs::read",
        "help": "use cx.repo"
    }))
    .unwrap();
    assert_eq!(legacy.severity, "error");
    assert_eq!(legacy.span, None);
    assert_eq!(legacy.suggestion, None);
    assert_eq!(legacy.help.as_deref(), Some("use cx.repo"));

    let full: CheckDiagnostic = serde_json::from_value(json!({
        "severity": "error",
        "code": "T0010",
        "message": "external crate `serde`",
        "span": {
            "start": 10,
            "end": 28,
            "start_line": 2,
            "start_col": 1,
            "end_line": 2,
            "end_col": 19
        },
        "line": 2,
        "col": 1,
        "snippet": "use serde::Serialize;",
        "help": "use tine_std::json",
        "suggestion": "use tine_std::json"
    }))
    .unwrap();
    let encoded = serde_json::to_value(&full).unwrap();
    assert_eq!(encoded["severity"], "error");
    assert_eq!(encoded["span"]["start"], 10);
    assert_eq!(encoded["span"]["end"], 28);
    assert_eq!(encoded["span"]["start_line"], 2);
    assert_eq!(encoded["span"]["start_col"], 1);
    assert_eq!(encoded["span"]["end_line"], 2);
    assert_eq!(encoded["span"]["end_col"], 19);
    assert_eq!(encoded["suggestion"], "use tine_std::json");
}

#[test]
fn grant_config_attenuate_work_overlay_and_vc_monotonicity() {
    // 1. work_overlay: parent None cannot adopt child Some(work_overlay)
    let parent_no_overlay = GrantConfig::default();
    let child_with_overlay = GrantConfig {
        work_overlay: Some(OverlayGrantConfig {
            base_dir: Some(PathBuf::from("/etc")),
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(parent_no_overlay.attenuate(&child_with_overlay).is_err());

    let child_default_overlay = GrantConfig {
        work_overlay: Some(OverlayGrantConfig::default()),
        ..Default::default()
    };
    assert!(parent_no_overlay.attenuate(&child_default_overlay).is_err());

    // 2. work_overlay: Some -> None preserves parent's overlay; Some -> Some narrows monotonically
    let parent_with_overlay = GrantConfig {
        work_dir: Some(PathBuf::from("/work")),
        work_overlay: Some(OverlayGrantConfig {
            base_dir: Some(PathBuf::from("/base")),
            max_bytes: 10_000,
            max_entries: 100,
            verify_base_hash: true,
            allow_vcs_metadata: false,
        }),
        ..Default::default()
    };
    let inherited = parent_with_overlay.attenuate(&GrantConfig::default()).unwrap();
    assert_eq!(inherited.work_overlay, parent_with_overlay.work_overlay);

    let narrowed_ov = parent_with_overlay
        .attenuate(&GrantConfig {
            work_overlay: Some(OverlayGrantConfig {
                base_dir: None,
                max_bytes: 4_096,
                max_entries: 50,
                verify_base_hash: true,
                allow_vcs_metadata: false,
            }),
            ..Default::default()
        })
        .unwrap();
    let ov = narrowed_ov.work_overlay.unwrap();
    assert_eq!(ov.base_dir, Some(PathBuf::from("/base")));
    assert_eq!(ov.max_bytes, 4_096);
    assert_eq!(ov.max_entries, 50);
    assert!(ov.verify_base_hash);
    assert!(!ov.allow_vcs_metadata);

    // Widening allow_vcs_metadata from false -> true fails; narrowing true -> false succeeds.
    assert!(
        parent_with_overlay
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    allow_vcs_metadata: true,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
    );
    let parent_allow_vcs = GrantConfig {
        work_overlay: Some(OverlayGrantConfig {
            allow_vcs_metadata: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    assert!(
        parent_allow_vcs
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    allow_vcs_metadata: true,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap()
            .work_overlay
            .unwrap()
            .allow_vcs_metadata
    );
    assert!(
        !parent_allow_vcs
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    allow_vcs_metadata: false,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .unwrap()
            .work_overlay
            .unwrap()
            .allow_vcs_metadata
    );

    // Widening / redirecting / disabling verify_base_hash fails
    assert!(
        parent_with_overlay
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    max_bytes: 20_000,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent_with_overlay
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    max_entries: 200,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent_with_overlay
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    verify_base_hash: false,
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent_with_overlay
            .attenuate(&GrantConfig {
                work_overlay: Some(OverlayGrantConfig {
                    base_dir: Some(PathBuf::from("/other")),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
    );

    // 3. vc: parent None -> child Some normalizes paths, unions default_protected_vc_paths, rejects invalid paths
    let child_vc = GrantConfig {
        vc: Some(VcGrantConfig {
            repos: vec!["repo1".into()],
            ro: vec!["./src//a/".into()],
            rw: vec!["src/../src/fix/".into()],
            deny: vec!["./src/fix/secret/".into()],
            protected_paths: vec![".git".into()],
        }),
        ..Default::default()
    };
    let attenuated_vc = parent_no_overlay.attenuate(&child_vc).unwrap();
    let vc = attenuated_vc.vc.unwrap();
    assert_eq!(vc.ro, vec!["src/a"]);
    assert_eq!(vc.rw, vec!["src/fix"]);
    assert_eq!(vc.deny, vec!["src/fix/secret"]);
    for def_p in default_protected_vc_paths() {
        assert!(vc.protected_paths.contains(&def_p), "missing {def_p}");
    }
    assert!(vc.protected_paths.contains(&".git".to_string()));

    // Child cannot omit `.wot` protection to grant `.wot` writes when parent.vc is None
    assert!(
        parent_no_overlay
            .attenuate(&GrantConfig {
                vc: Some(VcGrantConfig {
                    rw: vec![".wot/config".into()],
                    protected_paths: vec![],
                    ..Default::default()
                }),
                ..Default::default()
            })
            .is_err()
    );

    // Invalid relative paths in child.vc are rejected when parent.vc is None
    for bad in ["../escape", "/etc/passwd", "C:foo"] {
        assert!(
            parent_no_overlay
                .attenuate(&GrantConfig {
                    vc: Some(VcGrantConfig {
                        ro: vec![bad.into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .is_err(),
            "must reject `{bad}`"
        );
    }
}

#[test]
fn fs_grant_glob_literal_separator_braces_dir_dp_and_deny_checks() {
    // 1. literal_separator(true): `*`, `?`, `[...]` never match `/`
    let single_seg = FsGrantConfig {
        ro: vec!["src/*.rs".into(), "docs/?/[ab].md".into(), "*.toml".into()],
        rw: vec![],
        deny: vec![],
    }
    .compile()
    .unwrap();
    assert!(single_seg.allows_read("Cargo.toml"));
    assert!(!single_seg.allows_read("sub/Cargo.toml"));
    assert!(single_seg.allows_read("src/main.rs"));
    assert!(!single_seg.allows_read("src/nested/main.rs"));
    assert!(single_seg.allows_read("docs/x/a.md"));
    assert!(!single_seg.allows_read("docs/x/y/a.md"));

    // can_dir_match: `src/*.rs` allows `src` and rejects `src/nested`; `src/**/*.rs` allows `src/nested`
    assert!(single_seg.allows_subdir("src"));
    assert!(!single_seg.allows_subdir("src/nested"));
    assert!(single_seg.allows_subdir("docs"));
    assert!(single_seg.allows_subdir("docs/x"));
    assert!(!single_seg.allows_subdir("docs/x/y"));

    let recursive_glob = FsGrantConfig {
        ro: vec!["src/**/*.rs".into()],
        rw: vec![],
        deny: vec![],
    }
    .compile()
    .unwrap();
    assert!(recursive_glob.allows_read("src/main.rs"));
    assert!(recursive_glob.allows_read("src/nested/mod.rs"));
    assert!(recursive_glob.allows_read("src/a/b/c.rs"));
    assert!(recursive_glob.allows_subdir("src"));
    assert!(recursive_glob.allows_subdir("src/nested"));
    assert!(recursive_glob.allows_subdir("src/a/b"));
    assert!(!recursive_glob.allows_subdir("other"));

    // 2. Brace alternations `{a/b,c}` expand at compile time into normalized sub-rules
    let braced = FsGrantConfig {
        ro: vec!["src/{a/b,c}/*.rs".into(), "{docs,./assets/}".into()],
        rw: vec![],
        deny: vec![],
    }
    .compile()
    .unwrap();
    assert_eq!(
        braced.config().ro,
        vec!["src/a/b/*.rs", "src/c/*.rs", "docs", "assets"]
    );
    assert!(braced.allows_read("src/a/b/mod.rs"));
    assert!(braced.allows_read("src/c/lib.rs"));
    assert!(!braced.allows_read("src/a/lib.rs"));
    assert!(braced.allows_subdir("src/a"));
    assert!(braced.allows_subdir("src/a/b"));
    assert!(braced.allows_subdir("src/c"));
    assert!(!braced.allows_subdir("src/c/deep"));
    assert!(braced.allows_read("docs/readme.md"));
    assert!(braced.allows_read("assets/logo.png"));

    // Brace cap <= 64 enforced; invalid paths inside braces rejected
    let exact_64 = FsGrantConfig {
        ro: vec!["{a,b}/{c,d}/{e,f}/{g,h}/{i,j}/{k,l}".into()],
        ..Default::default()
    };
    assert_eq!(exact_64.compile().unwrap().config().ro.len(), 64);

    let over_64 = FsGrantConfig {
        ro: vec!["{a,b}/{c,d}/{e,f}/{g,h}/{i,j}/{k,l}/{m,n}".into()],
        ..Default::default()
    };
    assert!(over_64.compile().is_err());

    let flat_65 = FsGrantConfig {
        ro: vec![format!("{{{}}}", (0..65).map(|i| format!("p{i}")).collect::<Vec<_>>().join(","))],
        ..Default::default()
    };
    assert!(flat_65.compile().is_err());

    for bad in ["{../secret,ok}", "{/etc/passwd,ok}", "{C:foo,ok}", "{a,b", "a,b}"] {
        let cfg = FsGrantConfig {
            ro: vec![bad.into()],
            ..Default::default()
        };
        assert!(cfg.compile().is_err(), "must reject invalid brace `{bad}`");
    }

    // 3. dir/**/* and glob -> literal narrowing and root `*` vs `**` / `**/*`
    let dir_globstar_star = FsGrantConfig {
        ro: vec!["dir/**/*".into(), "src/**/*.rs".into(), "flat/*.txt".into()],
        rw: vec![],
        deny: vec![],
    };
    assert!(
        dir_globstar_star
            .attenuate(&FsGrantConfig {
                ro: vec!["dir/sub".into(), "dir/sub/file.txt".into()],
                ..Default::default()
            })
            .is_ok()
    );
    assert!(
        dir_globstar_star
            .attenuate(&FsGrantConfig {
                ro: vec!["src/main.rs".into(), "src/a/b/mod.rs".into(), "flat/a.txt".into()],
                ..Default::default()
            })
            .is_ok()
    );
    assert!(
        dir_globstar_star
            .attenuate(&FsGrantConfig {
                ro: vec!["flat/nested/a.txt".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        FsGrantConfig {
            ro: vec!["dir/*".into()],
            ..Default::default()
        }
        .attenuate(&FsGrantConfig {
            ro: vec!["dir/sub".into()],
            ..Default::default()
        })
        .is_err()
    );

    let root_star = FsGrantConfig {
        ro: vec!["*".into()],
        ..Default::default()
    };
    assert!(
        root_star
            .attenuate(&FsGrantConfig {
                ro: vec!["top.txt".into(), "*.rs".into()],
                ..Default::default()
            })
            .is_ok()
    );
    for multi in ["src/a.txt", "src/*.rs", "**", "**/*"] {
        assert!(
            root_star
                .attenuate(&FsGrantConfig {
                    ro: vec![multi.into()],
                    ..Default::default()
                })
                .is_err(),
            "root `*` must not cover `{multi}`"
        );
    }

    let root_globstar = FsGrantConfig {
        ro: vec!["**/*".into()],
        ..Default::default()
    };
    assert!(
        root_globstar
            .attenuate(&FsGrantConfig {
                ro: vec!["src/a/b.rs".into(), "docs".into()],
                ..Default::default()
            })
            .is_ok()
    );

    // 4. has_deny_inside_dir conservative & nested glob handling
    let nested_deny = FsGrantConfig {
        ro: vec![],
        rw: vec!["out".into()],
        deny: vec!["out/**/*.key".into(), "docs/secret/*.pem".into()],
    }
    .compile()
    .unwrap();
    assert!(nested_deny.has_deny_inside_dir("out"));
    assert!(nested_deny.has_deny_inside_dir("out/sub"));
    assert!(nested_deny.has_deny_inside_dir("out/sub/deep"));
    assert!(nested_deny.has_deny_inside_dir("docs"));
    assert!(nested_deny.has_deny_inside_dir("docs/secret"));
    assert!(!nested_deny.has_deny_inside_dir("docs/public"));
    assert!(!nested_deny.has_deny_inside_dir("other"));

    let leading_wc_deny = FsGrantConfig {
        ro: vec![],
        rw: vec![],
        deny: vec!["*/locked".into()],
    }
    .compile()
    .unwrap();
    assert!(leading_wc_deny.has_deny_inside_dir("out"));
    assert!(leading_wc_deny.has_deny_inside_dir("out/sub"));
}

#[test]
fn cbor_best_effort_id_extraction_and_postel_decode_tolerance() {
    let limits = FrameLimits {
        max_frame_bytes: 8192,
        max_chunk_bytes: 1024,
        max_json_depth: 4,
    };
    let codec = FrameCodec::with_encoding(limits, WireEncoding::Cbor);

    // 1. Non-string "session_id" followed by scalar "id" inside depth-exceeded CBOR map
    let mut hdr_non_str_sid = vec![
        0xa3, // map(3)
        0x6a, b's', b'e', b's', b's', b'i', b'o', b'n', b'_', b'i', b'd', // "session_id"
        0x18, 99, // integer 99 (non-string!)
        0x62, b'i', b'd', // "id"
        0x65, b'r', b'e', b'q', b'-', b'1', // "req-1"
        0x64, b'b', b'o', b'm', b'b', // "bomb"
    ];
    hdr_non_str_sid.extend_from_slice(&[0x81, 0x81, 0x81, 0x81, 0x81, 0x01]);
    let wire1 = raw_packet_frame(&hdr_non_str_sid, &[]);
    match codec.read_frame_partitioned(&mut Cursor::new(wire1)).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::JsonNestingExceeded { .. }));
            assert_eq!(rec.session_id, None);
            assert_eq!(rec.id, Some(json!("req-1")));
        }
        other => panic!("expected RecoverableError, got {other:?}"),
    }

    // 2. Non-finite float "id" followed by string "session_id" (both on InvalidCbor and on depth-exceeded CBOR)
    let hdr_nan_id = vec![
        0xa2, // map(2)
        0x62, b'i', b'd', // "id"
        0xfb, 0x7f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // f64 NaN
        0x6a, b's', b'e', b's', b's', b'i', b'o', b'n', b'_', b'i', b'd', // "session_id"
        0x64, b's', b'-', b'4', b'2', // "s-42"
    ];
    let wire2 = raw_packet_frame(&hdr_nan_id, &[]);
    match codec.read_frame_partitioned(&mut Cursor::new(wire2)).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::InvalidCbor(_)));
            assert_eq!(rec.id, None);
            assert_eq!(rec.session_id.as_deref(), Some("s-42"));
        }
        other => panic!("expected RecoverableError, got {other:?}"),
    }

    let mut hdr_nan_id_depth = vec![
        0xa3, // map(3)
        0x62, b'i', b'd', // "id"
        0xf9, 0x7e, 0x00, // f16 NaN
        0x6a, b's', b'e', b's', b's', b'i', b'o', b'n', b'_', b'i', b'd', // "session_id"
        0x64, b's', b'-', b'4', b'3', // "s-43"
        0x64, b'b', b'o', b'm', b'b', // "bomb"
    ];
    hdr_nan_id_depth.extend_from_slice(&[0x81, 0x81, 0x81, 0x81, 0x81, 0x01]);
    let wire2b = raw_packet_frame(&hdr_nan_id_depth, &[]);
    match codec.read_frame_partitioned(&mut Cursor::new(wire2b)).unwrap() {
        ReadFrameOutcome::RecoverableError(rec) => {
            assert!(matches!(rec.error, FrameError::JsonNestingExceeded { .. }));
            assert_eq!(rec.id, None);
            assert_eq!(rec.session_id.as_deref(), Some("s-43"));
        }
        other => panic!("expected RecoverableError, got {other:?}"),
    }

    // 3. decode_cbor remains Postel-tolerant regarding out-of-order keys and wider finite floats
    let non_sorted_wider_float = [
        0xa2, // map(2)
        0x62, b'b', b'b', 0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // "bb": 1.0 as f64
        0x61, b'a', 0x01, // "a": 1 (shorter key after longer key)
    ];
    assert_eq!(
        decode_cbor(&non_sorted_wider_float, 16).unwrap(),
        json!({"bb": 1.0, "a": 1})
    );
}

#[test]
fn frame_codec_eintr_retry_and_mismatched_handshake_rejection() {
    struct EintrReader {
        data: Vec<u8>,
        pos: usize,
        interrupt_on_reads: usize,
    }

    impl Read for EintrReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.interrupt_on_reads > 0 {
                self.interrupt_on_reads -= 1;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            // Deliver 1 byte at a time to exercise multi-read framing too
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    // 1. read_raw_frame_body retries Interrupted before byte 0 (and mid-frame)
    let codec = FrameCodec::default();
    let frame_bytes = codec
        .encode_frame(&json!({"op": "ping", "id": 7}), b"ok")
        .unwrap();
    let mut reader = EintrReader {
        data: frame_bytes,
        pos: 0,
        interrupt_on_reads: 3,
    };
    let read_back = codec.read_frame(&mut reader).unwrap();
    assert_eq!(read_back.op(), Some("ping"));
    assert_eq!(read_back.header["id"], 7);
    assert_eq!(read_back.payload, b"ok");
    // Clean EOF after EINTR at next frame boundary
    reader.interrupt_on_reads = 2;
    assert_eq!(codec.read_frame_opt(&mut reader).unwrap(), None);

    // 2. server_handshake_negotiate rejects explicit vsn/encoding mismatches
    let json_codec = FrameCodec::default();
    let cbor_codec = FrameCodec::with_encoding(FrameLimits::default(), WireEncoding::Cbor);
    let mismatched = [
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1, "encoding": "cbor"}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 2, "encoding": "json"}), &[])
            .unwrap(),
        cbor_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1, "encoding": "cbor"}), &[])
            .unwrap(),
        cbor_codec
            .encode_frame(&json!({"op": "hello", "vsn": 2, "encoding": "json"}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "ping", "vsn": 1, "encoding": "cbor"}), &[])
            .unwrap(),
        cbor_codec
            .encode_frame(&json!({"op": "ping", "vsn": 2, "encoding": "json"}), &[])
            .unwrap(),
    ];
    for wire in mismatched {
        let mut srv = FrameCodec::default();
        let mut r = Cursor::new(wire);
        let mut w = Vec::new();
        let err = srv.server_handshake_negotiate(&mut r, &mut w).unwrap_err();
        assert!(matches!(err, FrameError::HandshakeFailed(_)), "got {err:?}");
    }
}
