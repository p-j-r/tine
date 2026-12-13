#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use serde_json::{Value as JsonValue, json};
use tine_proto::{
    CapProfile, CheckDiagnostic, CheckReq, DEFAULT_CLOCK_SEED, DEFAULT_MAX_CHUNK_BYTES,
    DEFAULT_MAX_JSON_DEPTH, DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_ENTRIES,
    DEFAULT_PROTECTED_VC_PATHS, DEFAULT_RAND_SEED, FrameCodec, FrameError, FrameLimits,
    GrantConfig, HostLimits, ModuleReplyMsg, OVERLAY_MANIFEST_VERSION, OverlayCommitReq,
    OverlayEntry, OverlayGrantConfig, OverlayManifest, PROTOCOL_NAME, PROTOCOL_VERSION,
    RawFrame, RestoreReq, ResumeReplyMsg, ResumeReq, SessionIdReq, StartReq, VcGrantConfig,
    WireEncoding, WotErrorKind, check_json_depth, decode_etf, default_protected_vc_paths,
    encode_etf, is_protected_vc_path, is_protected_vc_path_with, map_wot_error_code,
    normalize_relative_path,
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
fn etf_roundtrip_all_json_types_and_zero_non_builtin_atoms() {
    let val = json!({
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

    let encoded = encode_etf(&val).unwrap();
    assert_eq!(encoded[0], 131);
    let decoded = decode_etf(&encoded, DEFAULT_MAX_JSON_DEPTH).unwrap();
    assert_eq!(decoded, val);

    // Ensure strings like "true", "false", "nil", and map keys NEVER become atoms!
    // Every SMALL_ATOM_UTF8_EXT (119) in encoded bytes must ONLY be "nil", "true", or "false",
    // and no ATOM_UTF8_EXT (118), ATOM_EXT (100), or SMALL_ATOM_EXT (115) may appear.
    let s_val = json!({
        "custom_key_atom_check": ["true", "false", "nil", "arbitrary_string"]
    });
    let s_enc = encode_etf(&s_val).unwrap();
    assert!(!s_enc.windows(b"custom_key_atom_check".len()).any(|w| w == b"custom_key_atom_check")
        || {
            // Find the binary tag immediately preceding "custom_key_atom_check": must be 109 (BINARY_EXT)
            let pos = s_enc
                .windows(b"custom_key_atom_check".len())
                .position(|w| w == b"custom_key_atom_check")
                .unwrap();
            assert_eq!(s_enc[pos - 5], 109); // BINARY_EXT + 4-byte len
            true
        });
    for forbidden in [b"true".as_slice(), b"false", b"nil", b"arbitrary_string"] {
        let pos = s_enc
            .windows(forbidden.len())
            .position(|w| w == forbidden)
            .unwrap();
        assert_eq!(s_enc[pos - 5], 109, "string {:?} must be BINARY_EXT", forbidden);
    }
}

#[test]
fn etf_decodes_erlang_specific_tags_and_rejects_malformed_inputs() {
    // 1. ATOM_UTF8_EXT (118), SMALL_ATOM_UTF8_EXT (119), ATOM_EXT (100), SMALL_ATOM_EXT (115)
    //    MAP_EXT (116) with atom keys + NIL_EXT, undefined/null/nil, Latin-1 atom 0xe9 ('é')
    let mut map_bytes = vec![
        131, 116, 0, 0, 0, 6, // MAP_EXT arity 6
    ];
    // key: SMALL_ATOM_EXT "op" -> val: ATOM_UTF8_EXT "check"
    map_bytes.extend_from_slice(&[115, 2, b'o', b'p', 118, 0, 5, b'c', b'h', b'e', b'c', b'k']);
    // key: ATOM_EXT "caf\xe9" -> val: SMALL_ATOM_EXT "undefined" (Null)
    map_bytes.extend_from_slice(&[100, 0, 4, b'c', b'a', b'f', 0xe9, 115, 9]);
    map_bytes.extend_from_slice(b"undefined");
    // key: SMALL_ATOM_UTF8_EXT "flag" -> val: SMALL_ATOM_UTF8_EXT "true"
    map_bytes.extend_from_slice(&[119, 4, b'f', b'l', b'a', b'g', 119, 4, b't', b'r', b'u', b'e']);
    // key: SMALL_ATOM_UTF8_EXT "null" -> val: SMALL_ATOM_UTF8_EXT "null"
    map_bytes.extend_from_slice(&[119, 4, b'n', b'u', b'l', b'l', 119, 4, b'n', b'u', b'l', b'l']);
    // key: BINARY_EXT "bytes" -> val: STRING_EXT [1, 2, 255]
    map_bytes.extend_from_slice(&[109, 0, 0, 0, 5]);
    map_bytes.extend_from_slice(b"bytes");
    map_bytes.extend_from_slice(&[107, 0, 3, 1, 2, 255]);
    // key: BINARY_EXT "tup" -> val: SMALL_TUPLE_EXT(2) {10, LARGE_TUPLE_EXT(1) {LARGE_BIG_EXT(u64::MAX)}}
    map_bytes.extend_from_slice(&[109, 0, 0, 0, 3, b't', b'u', b'p']);
    map_bytes.extend_from_slice(&[104, 2, 97, 10, 105, 0, 0, 0, 1, 111, 0, 0, 0, 8, 0]);
    map_bytes.extend_from_slice(&[0xff; 8]);

    let decoded = decode_etf(&map_bytes, 16).unwrap();
    assert_eq!(decoded["op"], "check");
    assert_eq!(decoded["café"], JsonValue::Null);
    assert_eq!(decoded["flag"], JsonValue::Bool(true));
    assert_eq!(decoded["null"], JsonValue::Null);
    assert_eq!(decoded["bytes"], json!([1, 2, 255]));
    assert_eq!(decoded["tup"], json!([10, [u64::MAX]]));

    // 2. Depth bound enforcement (64 ok, 65 fails, 10,000-deep bomb fails iteratively)
    let mut depth_64 = vec![131];
    for _ in 0..64 {
        depth_64.extend_from_slice(&[108, 0, 0, 0, 1]);
    }
    depth_64.extend_from_slice(&[97, 42]);
    depth_64.extend(std::iter::repeat_n(106, 64));
    assert!(decode_etf(&depth_64, 64).is_ok());
    assert!(matches!(
        decode_etf(&depth_64, 63),
        Err(FrameError::JsonNestingExceeded { depth: 64, max: 63 })
    ));

    let mut bomb = vec![131];
    for _ in 0..10_000 {
        bomb.extend_from_slice(&[108, 0, 0, 0, 1]);
    }
    bomb.push(106);
    assert!(matches!(
        decode_etf(&bomb, DEFAULT_MAX_JSON_DEPTH),
        Err(FrameError::JsonNestingExceeded {
            depth: 65,
            max: DEFAULT_MAX_JSON_DEPTH
        })
    ));

    // 3. Malformed / truncated / OOM-guard cases
    assert!(matches!(decode_etf(&[], 64), Err(FrameError::InvalidJson(_))));
    assert!(matches!(decode_etf(&[130, 97, 1], 64), Err(FrameError::InvalidJson(_))));
    assert!(matches!(decode_etf(&[131], 64), Err(FrameError::InvalidJson(_))));
    assert!(matches!(decode_etf(&[131, 97, 1, 97, 2], 64), Err(FrameError::InvalidJson(_))));
    assert!(matches!(decode_etf(&[131, 250], 64), Err(FrameError::InvalidJson(_))));
    // Huge list length u32::MAX must fail before OOM
    assert!(matches!(
        decode_etf(&[131, 108, 0xff, 0xff, 0xff, 0xff, 106], 64),
        Err(FrameError::InvalidJson(_))
    ));
    // Huge map arity u32::MAX must fail before OOM
    assert!(matches!(
        decode_etf(&[131, 116, 0xff, 0xff, 0xff, 0xff], 64),
        Err(FrameError::InvalidJson(_))
    ));
    // 0-length LIST_EXT with NIL_EXT tail decodes as []
    assert_eq!(decode_etf(&[131, 108, 0, 0, 0, 0, 106], 64).unwrap(), json!([]));
    assert!(matches!(
        decode_etf(&[131, 108, 0, 0, 0, 0, 97, 1], 64),
        Err(FrameError::InvalidJson(_))
    ));
    // Improper list (tail != NIL_EXT)
    assert!(matches!(
        decode_etf(&[131, 108, 0, 0, 0, 1, 97, 1, 97, 2], 64),
        Err(FrameError::InvalidJson(_))
    ));
    // Non-finite float (NaN)
    let mut nan_etf = vec![131, 70];
    nan_etf.extend_from_slice(&f64::NAN.to_be_bytes());
    assert!(matches!(decode_etf(&nan_etf, 64), Err(FrameError::InvalidJson(_))));
    // Invalid UTF-8 in BINARY_EXT
    assert!(matches!(
        decode_etf(&[131, 109, 0, 0, 0, 2, 0xff, 0xfe], 64),
        Err(FrameError::InvalidJson(_))
    ));
    // Non-binary/atom key in MAP_EXT
    assert!(matches!(
        decode_etf(&[131, 116, 0, 0, 0, 1, 97, 1, 97, 2], 64),
        Err(FrameError::InvalidJson(_))
    ));
    // >64-bit bignum
    assert!(matches!(
        decode_etf(&[131, 110, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 64),
        Err(FrameError::InvalidJson(_))
    ));
}

#[test]
fn frame_codec_json_and_etf_roundtrips_typed_frames_and_limits() {
    for encoding in [WireEncoding::Json, WireEncoding::Etf] {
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

    // Limits
    let chunk_err = json_codec
        .encode_frame(&json!({"op": "chunk", "stream": true}), &vec![b'x'; DEFAULT_MAX_CHUNK_BYTES + 1])
        .unwrap();
    assert!(matches!(
        json_codec.read_chunk_frame(&mut Cursor::new(&chunk_err)),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        json_codec.read_frame(&mut Cursor::new(&chunk_err)),
        Err(FrameError::FrameTooLarge { .. })
    ));
}

#[test]
fn frame_codec_handshakes_json_etf_and_rejections() {
    // 1. Backward-compatible JSON handshake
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
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION);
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

    // 2. Negotiated ETF handshake
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let srv_handle = thread::spawn(move || {
        let mut srv_codec = FrameCodec::default();
        let enc = srv_codec.server_handshake_negotiate(&mut s_r, &mut s_w)?;
        assert_eq!(enc, WireEncoding::Etf);
        assert_eq!(srv_codec.encoding, WireEncoding::Etf);
        let f = srv_codec.read_frame(&mut s_r)?;
        srv_codec.write_frame(&mut s_w, &json!({"op": "ok", "n": f.header["n"]}), &f.payload)
    });

    let mut cli_codec = FrameCodec::default();
    let welcome = cli_codec
        .client_handshake_with_encoding(&mut c_r, &mut c_w, WireEncoding::Etf)
        .unwrap();
    assert_eq!(welcome["encoding"], "etf");
    assert_eq!(cli_codec.encoding, WireEncoding::Etf);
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

    // 3. Handshake rejections
    let json_codec = FrameCodec::default();
    let bad_hellos = [
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1}), b"extra")
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "not_hello", "vsn": 1}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 2}), &[])
            .unwrap(),
        json_codec
            .encode_frame(&json!({"op": "hello", "vsn": 1, "encoding": "cbor"}), &[])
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

    // Client expecting ETF rejects welcome with "json"
    let bad_welcome = json_codec
        .encode_frame(
            &json!({"op": "welcome", "vsn": 1, "protocol": "eh-tine", "encoding": "json"}),
            &[],
        )
        .unwrap();
    let mut cli_codec = FrameCodec::default();
    let mut r = Cursor::new(bad_welcome);
    let mut w = Vec::new();
    let err = cli_codec
        .client_handshake_with_encoding(&mut r, &mut w, WireEncoding::Etf)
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
                &json!({"edits": [{"path": ".git/config"}]})
            )
            .is_err()
    );
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({"edits": [{"path": "sub/.git/hooks/pre-commit"}]})
            )
            .is_err()
    );
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({"edits": [{"path": ".wot/notes.md"}]})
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
            .authorize("commit", &json!({"edits": [{"path": "src/fix/.git/x"}]}))
            .is_err()
    );
    assert!(
        child_ok
            .authorize("commit", &json!({"edits": [{"path": "src/fix/OWNERS"}]}))
            .is_err()
    );

    // Other VcGrantConfig::authorize branches
    assert!(git_grant.authorize("repo", &json!({"repo": "repo1"})).is_ok());
    assert!(git_grant.authorize("repo", &json!({"repo": "other"})).is_err());
    assert!(git_grant.authorize("at", &json!({})).is_ok());
    assert!(git_grant.authorize("read", &json!({"path": "src/lib.rs"})).is_ok());
    assert!(git_grant.authorize("log", &json!({"root": "."})).is_ok());
    assert!(git_grant.authorize("search", &json!({"paths": ["src/a.rs"]})).is_ok());
    assert!(git_grant.authorize("diff", &json!({"root": "src"})).is_ok());
    assert!(git_grant.authorize("status", &json!({"root": "."})).is_ok());
    assert!(git_grant.authorize("submit", &json!({"root": "src"})).is_ok());
    assert!(git_grant.authorize("submit", &json!({"root": ".", "writable": false})).is_err());
    assert!(git_grant.authorize("bogus", &json!({})).is_err());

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
        code: "T0001".into(),
        message: "msg".into(),
        line: 1,
        col: 1,
        snippet: "x".into(),
        help: None,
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
    };
    let _mod_reply: ModuleReplyMsg =
        serde_json::from_value(json!({ "name": "helper", "found": false })).unwrap();
}
