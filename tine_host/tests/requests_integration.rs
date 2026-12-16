#![forbid(unsafe_code)]

use std::io::{Cursor, Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;
use tine_bc::BcModule;
use tine_check::{CheckOptions, check_source};
use tine_host::frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec, FrameError, FrameLimits,
    RawFrame, WireEncoding, cbor::{check_cbor_depth, decode_cbor, encode_cbor},
};
use tine_host::modules::ModuleRegistry;
use tine_host::overlay::{FsBlobStore, hydrate_vc_replay_log};
use tine_host::server::{CapProfile, HostServer, HostServerConfig};
use tine_std::host::{HostCallLog, ReplayHost};
use tine_vm::{Vm, VmLimits, VmOutcome};

struct ChannelReader {
    rx: mpsc::Receiver<u8>,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let first = match self.rx.recv() {
            Ok(b) => b,
            Err(_) => return Ok(0),
        };
        buf[0] = first;
        let mut count = 1;
        while count < buf.len() {
            match self.rx.try_recv() {
                Ok(b) => {
                    buf[count] = b;
                    count += 1;
                }
                Err(_) => break,
            }
        }
        Ok(count)
    }
}

struct ChannelWriter {
    tx: mpsc::Sender<u8>,
}

impl Write for ChannelWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        for &b in buf {
            self.tx
                .send(b)
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn duplex_pipes() -> ((ChannelReader, ChannelWriter), (ChannelReader, ChannelWriter)) {
    let (a_tx, b_rx) = mpsc::channel();
    let (b_tx, a_rx) = mpsc::channel();
    (
        (ChannelReader { rx: a_rx }, ChannelWriter { tx: a_tx }),
        (ChannelReader { rx: b_rx }, ChannelWriter { tx: b_tx }),
    )
}

fn make_cfg(_tmp: &TempDir) -> HostServerConfig {
    HostServerConfig::default()
}

/// Validates raw canonical RFC 8949 §4.2 CBOR map bytes emitted by the server:
/// - starts with CBOR major type 5 (`0xa0..=0xbf`)
/// - passes `check_cbor_depth` within `DEFAULT_MAX_JSON_DEPTH`
/// - decodes cleanly with `decode_cbor` into a JSON object without trailing bytes
/// - matches canonical `encode_cbor(&decoded)` byte-for-byte (enforcing canonical ints + §4.2.1 key order).
fn assert_canonical_cbor_map_header(bytes: &[u8]) {
    let first = bytes.first().copied().expect("non-empty CBOR header");
    assert_eq!(
        first & 0xe0,
        0xa0,
        "CBOR frame header must start with major type 5 map, got 0x{first:02x}"
    );
    check_cbor_depth(bytes, DEFAULT_MAX_JSON_DEPTH).expect("CBOR depth within default limit");
    let decoded = decode_cbor(bytes, DEFAULT_MAX_JSON_DEPTH).expect("canonical CBOR header must decode");
    assert!(decoded.is_object(), "CBOR frame header must decode to JSON object");
    let reencoded = encode_cbor(&decoded).expect("re-encode canonical CBOR");
    assert_eq!(
        bytes,
        reencoded.as_slice(),
        "wire CBOR header must strictly follow RFC 8949 §4.2 canonical encoding"
    );
}

#[test]
fn binary_vc_read_and_commit_2mib_single_frame_raw_payload() {
    let tmp = TempDir::new().unwrap();
    let blob_dir = tmp.path().join("blobs");
    let big_len = 2 * 1024 * 1024usize;
    let big_bytes: Vec<u8> = (0..big_len).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let expected_oid = format!("blake3:{}", blake3::hash(&big_bytes).to_hex());

    // FrameLimits raised only if >4MiB? 2 MiB fits well within default 4 MiB max_frame_bytes!
    let mut cfg = make_cfg(&tmp);
    cfg.blob_store_dir = Some(blob_dir.clone());
    cfg.vc_replay_by_object_id = true;

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let empty = tree.read("empty.bin").await?;
    assert_eq!(empty.len(), 0);
    let data = tree.read("big.bin").await?;
    let n = data.len();
    let rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: "src/out.bin".to_string(), content: Some(data) }],
        description: "write 2MiB".to_string(),
    }).await?;
    println!("len={n};rev={}", rev.rev_id);
    Ok(())
}
"#;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let server_handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "bin-2mib",
                "source": src,
                "grant": {
                    "vc": {
                        "repos": ["billing"],
                        "ro": ["."],
                        "rw": ["src"]
                    }
                },
                "limits": {
                    "max_fuel": 500_000_000u64,
                    "max_memory_bytes": 256 * 1024 * 1024u64
                }
            }),
            &[],
        )
        .unwrap();

    let mut seen_commit_payload = Vec::new();
    let done = loop {
        let f = codec.read_frame(&mut c_r).unwrap();
        match f.op() {
            Some("host_call") => {
                assert_eq!(f.header["capability"], "vc");
                let method = f.header["method"].as_str().unwrap();
                let (reply_val, reply_payload): (JsonValue, &[u8]) = match method {
                    "repo" => (json!({ "ok": true, "value": { "writable": true } }), &[]),
                    "at" => (
                        json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
                        &[],
                    ),
                    "read" => {
                        let path = f.header["args"]["path"].as_str().unwrap();
                        if path == "empty.bin" {
                            (
                                json!({
                                    "ok": true,
                                    "value": {
                                        "bytes_in_payload": true
                                    }
                                }),
                                &[],
                            )
                        } else {
                            assert_eq!(path, "big.bin");
                            (
                                json!({
                                    "ok": true,
                                    "value": {
                                        "bytes_in_payload": true,
                                        "object_id": expected_oid
                                    }
                                }),
                                &big_bytes,
                            )
                        }
                    }
                    "commit" => {
                        let edit = &f.header["args"]["edits"][0];
                        assert_eq!(edit["path"], "src/out.bin");
                        assert!(
                            edit.get("content").is_none(),
                            "binary vc.commit must not embed JSON byte array"
                        );
                        assert_eq!(edit["content_offset"], 0);
                        assert_eq!(edit["content_len"], big_len);
                        assert_eq!(f.payload.len(), big_len);
                        seen_commit_payload = f.payload;
                        (
                            json!({ "ok": true, "value": { "change_id": "c1", "rev_id": "r2" } }),
                            &[],
                        )
                    }
                    other => panic!("unexpected vc method {other}"),
                };
                codec
                    .write_frame(
                        &mut c_w,
                        &json!({
                            "op": "resume",
                            "session_id": "bin-2mib",
                            "reply": reply_val
                        }),
                        reply_payload,
                    )
                    .unwrap();
            }
            Some("done") => break f,
            other => panic!("unexpected frame {other:?}: {:?}", f.header),
        }
    };

    assert_eq!(done.header["stdout"], format!("len={big_len};rev=r2\n"));
    assert_eq!(seen_commit_payload, big_bytes);

    // Verify replay_log captured compact object_ids and hydrates cleanly from FsBlobStore.
    let log: HostCallLog = serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    let big_read = log
        .records
        .iter()
        .find(|r| {
            r.capability == "vc"
                && r.method == "read"
                && r.args["path"].as_str() == Some("big.bin")
        })
        .unwrap();
    let rec_obj = big_read.result.as_ref().unwrap();
    assert_eq!(rec_obj["object_id"].as_str(), Some(expected_oid.as_str()));
    assert!(rec_obj["bytes"].is_null());

    let store = FsBlobStore::new(blob_dir);
    let hydrated = hydrate_vc_replay_log(&log, &store).unwrap();
    let checked = check_source(src, CheckOptions::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let mut replay_vm = Vm::new_with_profile(
        bc,
        CapProfile::WOT,
        false,
        VmLimits {
            max_fuel: 500_000_000,
            max_memory_bytes: 256 * 1024 * 1024,
            ..VmLimits::default()
        },
    )
    .unwrap();
    let replay_host = ReplayHost::new(hydrated);
    let out = replay_vm.run_with_backend(&replay_host);
    assert!(matches!(out, VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, done.header["stdout"].as_str().unwrap());
    assert!(replay_host.is_exhausted());

    drop(c_w);
    drop(c_r);
    server_handle.join().unwrap().unwrap();
}

#[test]
fn cbor_wire_encoding_roundtrip_and_canonical_keys() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_cfg(&tmp);

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("app").await?.at("main@tip").await?;
    let bytes = tree.read("a.txt").await?;
    let rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: "src/b.txt".to_string(), content: Some(bytes) }],
        description: "cbor roundtrip".to_string(),
    }).await?;
    let chk = tree.check(&rev.change_id, true).await?;
    println!("cbor={}|{}", rev.rev_id, chk.passed);
    Ok(())
}
"#;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let server_handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let mut codec = FrameCodec::default();
    let welcome = codec
        .client_handshake_with_encoding(&mut c_r, &mut c_w, WireEncoding::Cbor)
        .unwrap();
    assert_eq!(welcome["vsn"], 2);
    assert_eq!(welcome["encoding"], "cbor");
    assert_eq!(codec.encoding, WireEncoding::Cbor);

    // Helper reading one raw frame from `c_r`, asserting canonical RFC 8949 CBOR on header bytes,
    // and decoding with `codec`.
    let read_verified_cbor = |r: &mut ChannelReader, c: &FrameCodec| -> RawFrame {
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf).unwrap();
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; frame_len];
        r.read_exact(&mut body).unwrap();
        let header_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        assert_canonical_cbor_map_header(&body[4..4 + header_len]);
        c.decode_frame_body(&body, FrameLimits::default().max_frame_bytes)
            .unwrap()
    };

    // 1. Check over CBOR
    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "check", "id": "cbor-chk", "source": src }),
            &[],
        )
        .unwrap();
    let checked = read_verified_cbor(&mut c_r, &codec);
    assert_eq!(checked.op(), Some("checked"));
    assert_eq!(checked.header["id"], "cbor-chk");
    assert_eq!(checked.header["ok"], true);
    let bc_hash = checked.header["bytecode_hash"].as_str().unwrap().to_string();

    // 2. Start by bytecode_hash over CBOR using canonical `start_session`
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "session_id": "cbor-s1",
                "bytecode_hash": bc_hash,
                "grant": { "vc": { "repos": ["app"], "ro": ["."], "rw": ["src"] } },
                "limits": {}
            }),
            &[],
        )
        .unwrap();

    // Drive past binary `vc.read` and binary `vc.commit`, pause at `vc.check`,
    // then snapshot -> stop_session -> restore -> resume -> done!
    let mut commit_payload = Vec::new();
    let mut seq = 0u64;
    loop {
        let hc = read_verified_cbor(&mut c_r, &codec);
        assert_eq!(hc.op(), Some("host_call"));
        seq += 1;
        let expected_call_id = format!("call-{seq}");
        assert_eq!(hc.header["call_id"], expected_call_id);
        let method = hc.header["method"].as_str().unwrap();
        if method == "check" {
            break;
        }
        let (result, payload): (JsonValue, &[u8]) = match method {
            "repo" => (json!({ "writable": true }), &[]),
            "at" => (json!({ "rev": "main@1", "writable": true }), &[]),
            "read" => (json!({ "bytes_in_payload": true }), b"cbor-bytes"),
            "commit" => {
                assert_eq!(hc.header["args"]["edits"][0]["content_offset"], 0);
                assert_eq!(hc.header["args"]["edits"][0]["content_len"], 10);
                commit_payload = hc.payload;
                (
                    json!({ "change_id": "c1", "rev_id": "rev:cbor" }),
                    &[],
                )
            }
            other => panic!("unexpected method {other}"),
        };
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "resume",
                    "session_id": "cbor-s1",
                    "call_id": expected_call_id,
                    "ok": true,
                    "result": result,
                }),
                payload,
            )
            .unwrap();
    }
    assert_eq!(commit_payload, b"cbor-bytes");

    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "snapshot", "session_id": "cbor-s1" }),
            &[],
        )
        .unwrap();
    let snap = read_verified_cbor(&mut c_r, &codec);
    assert_eq!(snap.op(), Some("snapshot"));

    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "stop_session", "session_id": "cbor-s1" }),
            &[],
        )
        .unwrap();

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "cbor-s2",
                "bytecode_hash": bc_hash,
                "grant": { "vc": { "repos": ["app"], "ro": ["."], "rw": ["src"] } },
                "limits": {},
                "clock_ms": snap.header["clock_ms"],
                "rng_state": snap.header["rng_state"]
            }),
            &snap.payload,
        )
        .unwrap();
    let restored_hc = read_verified_cbor(&mut c_r, &codec);
    assert_eq!(restored_hc.op(), Some("host_call"));
    assert_eq!(restored_hc.header["method"], "check");
    assert_eq!(restored_hc.header["call_id"], "call-1");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "cbor-s2",
                "call_id": "call-1",
                "ok": true,
                "result": { "passed": true, "action_result_ids": [] }
            }),
            &[],
        )
        .unwrap();
    let done = read_verified_cbor(&mut c_r, &codec);
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "cbor=rev:cbor|true\n");

    drop(c_w);
    drop(c_r);
    server_handle.join().unwrap().unwrap();
}

#[test]
fn vc_grant_configurable_protected_paths_git_and_default() {
    use tine_host::server::VcGrantConfig;

    // 1. Grant-level verification: Git `[".git"]` blocks `.git/config` and allows `.wot/notes`,
    //    whereas default blocks `.wot/config` and allows `.git/config`.
    let git_grant = VcGrantConfig {
        repos: vec!["r".into()],
        ro: vec![".".into()],
        rw: vec![".".into()],
        deny: vec![],
        protected_paths: vec![".git".into()],
    };
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({ "repo": "r", "edits": [{ "path": ".git/config" }] })
            )
            .is_err()
    );
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({ "repo": "r", "edits": [{ "path": ".wot/notes" }] })
            )
            .is_ok()
    );
    assert!(
        git_grant
            .attenuate(&VcGrantConfig {
                rw: vec![".git/hooks".into()],
                protected_paths: vec![],
                ..Default::default()
            })
            .is_err()
    );

    let default_grant = VcGrantConfig {
        repos: vec!["r".into()],
        ro: vec![".".into()],
        rw: vec![".".into()],
        ..Default::default()
    };
    assert!(
        default_grant
            .authorize(
                "commit",
                &json!({ "repo": "r", "edits": [{ "path": ".wot/config" }] })
            )
            .is_err()
    );
    assert!(
        default_grant
            .authorize(
                "commit",
                &json!({ "repo": "r", "edits": [{ "path": ".git/config" }] })
            )
            .is_ok()
    );

    // 2. End-to-end HostServer enforcement: Git `protected_paths: [".git"]` blocks `.git/config`
    //    before reaching the brain while allowing normal files; default allows `.git/config` and
    //    blocks `.wot/config`.
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("r").await?.at("main@tip").await?;
    let git_res = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "c1".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: ".git/config".to_string(), content: Some(b"evil".to_vec()) }],
        description: "touch git".to_string(),
    }).await;
    let wot_res = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "c1".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: ".wot/config".to_string(), content: Some(b"no".to_vec()) }],
        description: "touch wot".to_string(),
    }).await;
    let ok_res = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "c1".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: "src/main.rs".to_string(), content: Some(b"ok".to_vec()) }],
        description: "touch src".to_string(),
    }).await;
    println!(
        "git_denied={};wot_denied={};ok={}",
        matches!(git_res, Err(TineError::PermissionDenied(_))),
        matches!(wot_res, Err(TineError::PermissionDenied(_))),
        ok_res.is_ok()
    );
    Ok(())
}
"#;

    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "git-prot",
            "source": src,
            "grant": {
                "vc": {
                    "repos": ["r"],
                    "ro": ["."],
                    "rw": ["."],
                    "protected_paths": [".git"]
                }
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();

    let mut committed_paths = Vec::new();
    while cur.op() == Some("host_call") {
        let method = cur.header["method"].as_str().unwrap();
        let reply = match method {
            "repo" => json!({ "ok": true, "value": { "writable": true } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
            "commit" => {
                committed_paths.push(
                    cur.header["args"]["edits"][0]["path"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                );
                json!({ "ok": true, "value": { "change_id": "c1", "rev_id": "r1" } })
            }
            other => panic!("unexpected method {other}"),
        };
        cur = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "git-prot",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur.op(), Some("done"));
    assert_eq!(
        cur.header["stdout"],
        "git_denied=true;wot_denied=true;ok=true\n"
    );
    assert_eq!(committed_paths, vec!["src/main.rs"]);

    // Default grant (no `protected_paths` field): blocks `.wot/config`, allows `.git/config`!
    let mut cur2 = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "default-prot",
            "source": src,
            "grant": {
                "vc": {
                    "repos": ["r"],
                    "ro": ["."],
                    "rw": ["."]
                }
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();

    let mut committed_paths2 = Vec::new();
    while cur2.op() == Some("host_call") {
        let method = cur2.header["method"].as_str().unwrap();
        let reply = match method {
            "repo" => json!({ "ok": true, "value": { "writable": true } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
            "commit" => {
                committed_paths2.push(
                    cur2.header["args"]["edits"][0]["path"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                );
                json!({ "ok": true, "value": { "change_id": "c1", "rev_id": "r2" } })
            }
            other => panic!("unexpected method {other}"),
        };
        cur2 = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "default-prot",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur2.op(), Some("done"));
    assert_eq!(
        cur2.header["stdout"],
        "git_denied=false;wot_denied=true;ok=true\n"
    );
    assert_eq!(committed_paths2, vec![".git/config", "src/main.rs"]);
}

#[test]
fn cap_profile_enforcement_default_wot_ro_and_repo_dir_auto_enable() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join("hello.txt"), "from-repo").unwrap();

    let mut srv = HostServer::new(make_cfg(&tmp));

    let repo_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let s = cx.repo.read_to_string("hello.txt").await?;
    println!("repo={s}");
    Ok(())
}
"#;
    // 1. Default `check` (Wot) rejects `cx.repo` with T0110, and default `start` rejects it too.
    let chk_default = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": repo_src
    })));
    assert_eq!(chk_default[0].op(), Some("checked"));
    assert_eq!(chk_default[0].header["ok"], false);
    assert_eq!(chk_default[0].header["errors"][0]["code"], "T0110");

    let start_default = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "no-repo",
        "source": repo_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(start_default[0].op(), Some("error"));
    assert_eq!(start_default[0].header["kind"], "compile");

    // 2. Providing `grant.repo_dir: Some(...)` auto-enables `cx.repo`!
    let start_repo_dir = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "has-repo",
        "source": repo_src,
        "grant": { "repo_dir": repo_dir },
        "limits": {}
    })));
    assert_eq!(start_repo_dir[0].op(), Some("done"));
    assert_eq!(start_repo_dir[0].header["stdout"], "repo=from-repo\n");

    // 3. `wot-ro` rejects `tree.commit` statically at `check` and `start`, AND at runtime if
    //    precompiled with `profile: "wot"` and started under `grant.profile: "wot-ro"`.
    let vc_commit_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("r").await?.at("main@tip").await?;
    let res = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: "src/a.rs".to_string(), content: Some(b"x".to_vec()) }],
        description: "try".to_string(),
    }).await;
    println!("denied={}", matches!(res, Err(TineError::PermissionDenied(_))));
    Ok(())
}
"#;
    let chk_ro = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": vc_commit_src,
        "profile": "wot-ro"
    })));
    assert_eq!(chk_ro[0].op(), Some("checked"));
    assert_eq!(chk_ro[0].header["ok"], false);
    assert_eq!(chk_ro[0].header["errors"][0]["code"], "T0110");

    let start_ro = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "ro-static",
        "source": vc_commit_src,
        "grant": { "profile": "wot-ro" },
        "limits": {}
    })));
    assert_eq!(start_ro[0].op(), Some("error"));
    assert_eq!(start_ro[0].header["kind"], "compile");

    // Precompile under `wot`, then run under `wot-ro` -> runtime denies `vc.commit`!
    let chk_rw = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": vc_commit_src,
        "profile": "wot"
    })));
    assert_eq!(chk_rw[0].header["ok"], true);
    let rw_hash = chk_rw[0].header["bytecode_hash"].as_str().unwrap();

    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "ro-runtime",
            "bytecode_hash": rw_hash,
            "grant": {
                "profile": "wot-ro",
                "vc": { "repos": ["r"], "ro": ["."], "rw": ["."] }
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    while cur.op() == Some("host_call") {
        let method = cur.header["method"].as_str().unwrap();
        let reply = match method {
            "repo" => json!({ "ok": true, "value": { "writable": true } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
            "commit" => panic!("wot-ro must block vc.commit before forwarding to brain"),
            other => panic!("unexpected {other}"),
        };
        cur = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "ro-runtime",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur.op(), Some("done"));
    assert_eq!(cur.header["stdout"], "denied=true\n");
}

#[test]
fn bytecode_cache_hits_lru_eviction_invalidation_payload_and_200_lean_sessions() {
    let tmp = TempDir::new().unwrap();

    // 1. Check -> Start by bytecode_hash -> Snapshot -> Restore by bytecode_hash, plus miss & TBC1.
    let mut cfg = make_cfg(&tmp);
    cfg.bytecode_cache_capacity = 2;
    let reg = ModuleRegistry::new();
    reg.register("util", "1", "pub fn scale(x: i64) -> i64 { x * 2 }\n");
    let mut srv = HostServer::with_modules(cfg, reg.clone());

    let lib_prog = r#"
use tine_std::prelude::*;
use lib::util::scale;
pub async fn run(cx: Cx) -> Result<()> {
    let ans = cx.judge.ask(JsonValue::String("s".to_string()), vec![JudgeQuestion::noul("q1", "ok?")], None).await?;
    println!("v={};ok={}", scale(21), ans.all_yes());
    Ok(())
}
"#;

    let chk1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": lib_prog
    })));
    assert_eq!(chk1[0].header["ok"], true);
    let h1 = chk1[0].header["bytecode_hash"].as_str().unwrap().to_string();
    assert_eq!(srv.bytecode_cache_stats(), (0, 1));
    assert_eq!(srv.cached_bytecode_count(), 1);

    // Second check hits cache!
    let chk1_again = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": lib_prog
    })));
    assert_eq!(chk1_again[0].header["bytecode_hash"], h1);
    assert_eq!(srv.bytecode_cache_stats(), (1, 1));

    // Update `lib::util` -> fingerprint changes -> cache miss and new hash!
    reg.register("util", "2", "pub fn scale(x: i64) -> i64 { x * 3 }\n");
    let chk2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": lib_prog
    })));
    let h2 = chk2[0].header["bytecode_hash"].as_str().unwrap().to_string();
    assert_ne!(h1, h2);
    assert_eq!(srv.bytecode_cache_stats(), (1, 2));
    assert_eq!(srv.cached_bytecode_count(), 2);

    // LRU capacity is 2 -> checking a 3rd distinct program evicts `h1`!
    let third_prog = "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { println!(\"third\"); Ok(()) }\n";
    let chk3 = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": third_prog
    })));
    assert_eq!(chk3[0].header["ok"], true);
    assert_eq!(srv.cached_bytecode_count(), 2);

    // Evicted `h1` without source returns `bytecode_not_cached`.
    let miss_start = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "evicted-start",
        "bytecode_hash": h1,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(miss_start[0].op(), Some("error"));
    assert_eq!(miss_start[0].header["kind"], "bytecode_not_cached");

    // `h2` is still cached -> start by `bytecode_hash`, snapshot, restore by `bytecode_hash`!
    let s_h2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "cached-h2",
        "bytecode_hash": h2,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(s_h2[0].op(), Some("host_call"));

    let snap = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "cached-h2"
    })));
    assert_eq!(snap[0].op(), Some("snapshot"));
    srv.handle_frame(&RawFrame::json(json!({
        "op": "stop",
        "session_id": "cached-h2"
    })));

    let rest_h2 = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "restored-h2",
            "bytecode_hash": h2,
            "grant": {},
            "limits": {}
        }),
        snap[0].payload.clone(),
    ));
    assert_eq!(rest_h2[0].op(), Some("host_call"));
    let done_h2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "restored-h2",
        "reply": {
            "ok": true,
            "value": {
                "answers": {
                    "q1": { "id": "q1", "type": "noul", "answer": "yes", "prob": 0.99, "calibrated": true }
                },
                "calibrated": true,
                "backend": "test",
                "cached": false,
                "latency_ms": 1
            }
        }
    })));
    assert_eq!(done_h2[0].op(), Some("done"));
    assert_eq!(done_h2[0].header["stdout"], "v=63;ok=true\n");

    // `start` with `bytecode_in_payload: true` and `restore` with `bytecode_len: Some(len)`!
    let tbc_checked = check_source(lib_prog, CheckOptions::default());
    let tbc_bytes = BcModule::encode(
        &tine_bc::compile_program(&tbc_checked.program).unwrap(),
    );
    let tbc_hash = BcModule::decode(&tbc_bytes).unwrap().blake3_hash();
    let s_tbc = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "start",
            "session_id": "tbc-start",
            "bytecode_in_payload": true,
            "bytecode_hash": tbc_hash,
            "grant": {},
            "limits": {}
        }),
        tbc_bytes.clone(),
    ));
    assert_eq!(s_tbc[0].op(), Some("host_call"));
    let snap_tbc = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "tbc-start"
    })));
    let mut combined_payload = tbc_bytes.clone();
    combined_payload.extend_from_slice(&snap_tbc[0].payload);
    let rest_tbc = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "tbc-restored",
            "bytecode_len": tbc_bytes.len(),
            "grant": {},
            "limits": {}
        }),
        combined_payload,
    ));
    assert_eq!(rest_tbc[0].op(), Some("host_call"));

    // 2. 200 concurrent paused sessions sharing ONE `Arc<BcModule>`, zero `SourceBundle`, empty `replay_log`.
    let mut lean_srv = HostServer::new(make_cfg(&tmp));
    let pause_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _t = cx.clock.now().await?;
    let h = cx.agents.spawn(Task::new("work")).await?;
    let r = cx.agents.wait(&h).await?;
    println!("rep={}", r.summary());
    Ok(())
}
"#;

    for i in 0..200 {
        let sid = format!("lean-{i:03}");
        let hc = lean_srv.handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": sid,
            "source": pause_src,
            "grant": {},
            "limits": {}
        })));
        assert_eq!(hc[0].op(), Some("host_call"));
        assert_eq!(hc[0].header["method"], "spawn");
    }

    assert_eq!(lean_srv.bytecode_cache_stats(), (199, 1));
    assert_eq!(lean_srv.cached_bytecode_count(), 1);
    assert!(
        lean_srv.session_bytecode_ref_count("lean-000").unwrap() >= 200,
        "expected >= 200 strong refs to shared Arc<BcModule>, got {:?}",
        lean_srv.session_bytecode_ref_count("lean-000")
    );

    let snap0 = lean_srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "lean-000"
    })));
    let snap0_log: HostCallLog =
        serde_json::from_value(snap0[0].header["replay_log"].clone()).unwrap();
    assert!(
        snap0_log.records.is_empty(),
        "default replay_log should be empty when record_replay_log is false"
    );

    for i in 0..200 {
        let sid = format!("lean-{i:03}");
        let hc2 = lean_srv.handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": sid,
            "reply": { "ok": true, "value": { "id": format!("a-{i}") } }
        })));
        assert_eq!(hc2[0].op(), Some("host_call"));
        let done = lean_srv.handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": sid,
            "reply": {
                "ok": true,
                "value": {
                    "found": true,
                    "summary": "ok",
                    "text": "",
                    "status": "ok",
                    "ok": true,
                    "data": null
                }
            }
        })));
        assert_eq!(done[0].op(), Some("done"));
        let done_log: HostCallLog =
            serde_json::from_value(done[0].header["replay_log"].clone()).unwrap();
        assert!(done_log.records.is_empty());
    }
    assert!(lean_srv.active_session_ids().is_empty());
}

#[test]
fn nonblocking_port_multiplexing_stop_preemption_and_max_time_ms() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_cfg(&tmp);

    let spin_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut x = 0i64;
    loop {
        x = x.wrapping_add(1);
    }
    Ok(())
}
"#;
    let fast_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let rep = cx.judge.ask(JsonValue::String("q".to_string()), vec![JudgeQuestion::noul("q1", "ok?")], None).await?;
    println!("fast={}", rep.all_yes());
    Ok(())
}
"#;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let server_handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        let res = srv.serve(&mut s_r, &mut s_w);
        (res, srv.has_session("spin-1"))
    });

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    // 1. Start CPU-bound infinite loop session (very high fuel, no max_time_ms).
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "spin-1",
                "source": spin_src,
                "grant": {},
                "limits": { "max_fuel": 100_000_000_000u64 }
            }),
            &[],
        )
        .unwrap();

    // Give worker a tiny moment to start spinning, then verify `check`, `fast-1` start/resume,
    // and `snapshot(spin-1) -> session_busy` all complete without blocking on `spin-1`!
    thread::sleep(Duration::from_millis(20));

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "snapshot",
                "session_id": "spin-1"
            }),
            &[],
        )
        .unwrap();
    let busy = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(busy.op(), Some("error"));
    assert_eq!(busy.header["kind"], "session_busy");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "check",
                "id": "concurrent-chk",
                "source": fast_src
            }),
            &[],
        )
        .unwrap();
    let chk = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(chk.op(), Some("checked"));
    assert_eq!(chk.header["id"], "concurrent-chk");
    assert_eq!(chk.header["ok"], true);

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "fast-1",
                "source": fast_src,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let hc = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    assert_eq!(hc.header["session_id"], "fast-1");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "fast-1",
                "reply": {
                    "ok": true,
                    "value": {
                        "answers": {
                            "q1": { "id": "q1", "type": "noul", "answer": "yes", "prob": 0.99, "calibrated": true }
                        },
                        "calibrated": true,
                        "backend": "test",
                        "cached": false,
                        "latency_ms": 1
                    }
                }
            }),
            &[],
        )
        .unwrap();
    let fast_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(fast_done.op(), Some("done"));
    assert_eq!(fast_done.header["session_id"], "fast-1");
    assert_eq!(fast_done.header["stdout"], "fast=true\n");

    // 2. Preempt `spin-1` with `stop` -> stops immediately without emitting any frame for `spin-1`.
    codec
        .write_frame(&mut c_w, &json!({ "op": "stop", "session_id": "spin-1" }), &[])
        .unwrap();

    // 3. Test `max_time_ms: Some(40)` on tight infinite loop terminates with `limit` / `time`.
    let t0 = Instant::now();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "timed-spin",
                "source": spin_src,
                "grant": {},
                "limits": {
                    "max_fuel": 100_000_000_000u64,
                    "max_time_ms": 40
                }
            }),
            &[],
        )
        .unwrap();
    let lim = codec.read_frame(&mut c_r).unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(lim.op(), Some("limit"));
    assert_eq!(lim.header["session_id"], "timed-spin");
    assert_eq!(lim.header["kind"], "timeout");
    assert_eq!(lim.header["recoverable"], false);
    assert!(
        elapsed < Duration::from_secs(2),
        "timed loop took too long: {elapsed:?}"
    );

    // Ensure no extra frame arrives for `spin-1` after EOF.
    drop(c_w);
    assert!(codec.read_frame_opt(&mut c_r).unwrap().is_none());
    drop(c_r);
    let (srv_res, spin_still_exists) = server_handle.join().unwrap();
    srv_res.unwrap();
    assert!(!spin_still_exists);
}

#[test]
fn cbor_handshake_client_roundtrip_via_cursor() {
    // Verify `FrameCodec::encode_typed_frame` / `Cursor` roundtrip with CBOR encoding.
    let mut codec = FrameCodec {
        limits: FrameLimits::default(),
        encoding: WireEncoding::Cbor,
    };
    let header = json!({ "op": "checked", "ok": true, "errors": [], "bytecode_hash": "blake3:00" });
    let wire = codec.encode_typed_frame(&header, b"payload").unwrap();
    let decoded = codec.read_frame(&mut Cursor::new(wire)).unwrap();
    assert_eq!(decoded.header, header);
    assert_eq!(decoded.payload, b"payload");
    codec.encoding = WireEncoding::Json;
    assert_eq!(codec.encoding, WireEncoding::Json);
}

#[test]
fn config_backwards_compat_local_profile_and_local_caps_recording_helpers() {
    use tine_host::local_caps::{LocalCaps, LocalCapsConfig};
    use tine_std::host::{HostCallLog, HostRequest};
    use tine_std::json::Value as TineJsonValue;

    // 1. Legacy JSON HostServerConfig without R5/R6 fields deserializes with defaults.
    let legacy_json = r#"{"vc_replay_by_object_id": true}"#;
    let parsed: HostServerConfig = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(parsed.bytecode_cache_capacity, 256);
    assert_eq!(parsed.worker_threads, 0);
    assert!(!parsed.default_record_replay_log);
    assert!(parsed.vc_replay_by_object_id);

    // 2. LocalCaps recording helpers.
    let mut caps = LocalCaps::new(LocalCapsConfig::default()).unwrap();
    assert!(!caps.is_recording());
    caps.dispatch(&HostRequest {
        capability: "clock".into(),
        method: "now".into(),
        args: TineJsonValue::Null,
    })
    .unwrap();
    assert!(caps.log().records.is_empty());

    let mut caps_rec = caps.with_record_replay_log(true);
    assert!(caps_rec.is_recording());
    caps_rec
        .dispatch(&HostRequest {
            capability: "clock".into(),
            method: "now".into(),
            args: TineJsonValue::Null,
        })
        .unwrap();
    assert_eq!(caps_rec.log().records.len(), 1);

    let restored = LocalCaps::from_restored(
        None,
        None,
        0,
        1,
        true,
        true,
        caps_rec.log().clone(),
    )
    .unwrap();
    assert!(restored.is_recording());
    let restored_empty = LocalCaps::from_restored(
        None,
        None,
        0,
        1,
        true,
        true,
        HostCallLog::default(),
    )
    .unwrap();
    assert!(!restored_empty.is_recording());

    // 3. `profile: "local"` allows `cx.repo` and rejects `cx.vc`.
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));
    let vc_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _r = cx.vc.repo("x").await?;
    Ok(())
}
"#;
    let chk_local = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "source": vc_src,
        "profile": "local"
    })));
    assert_eq!(chk_local[0].header["ok"], false);
    assert_eq!(chk_local[0].header["errors"][0]["code"], "T0110");
}

#[test]
fn done_result_ok_err_truncation_panic_and_non_result() {
    let tmp = TempDir::new().unwrap();
    let work_base = tmp.path().join("base");
    std::fs::create_dir_all(&work_base).unwrap();
    std::fs::write(work_base.join("in.txt"), "base").unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    // 1. Ok(()) -> done.result = {"ok": true}
    let ok_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    println!("ok:{t}");
    Ok(())
}
"#;
    let ok_done = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "done-ok",
        "source": ok_src,
        "record_replay_log": true,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(ok_done[0].op(), Some("done"));
    assert_eq!(ok_done[0].header["result"], json!({ "ok": true }));
    assert!(ok_done[0].header["replay_log"]["records"].as_array().unwrap().len() == 1);

    // 2. Err(TineError::Rejected(...)) -> done.result = {"ok": false, "error": {"kind": "Rejected", "message": ...}}
    //    with full metrics, replay_log, work_overlay, and work_overlay_diff!
    let err_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _t = cx.clock.now().await?;
    cx.work.write("out.txt", "dirty").await?;
    println!("before-err");
    eprintln!("warn-err");
    Err(TineError::Rejected("bad change".to_string()))
}
"#;
    let err_done = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "done-err",
        "source": err_src,
        "record_replay_log": true,
        "grant": {
            "work_overlay": { "base_dir": work_base }
        },
        "limits": {}
    })));
    assert_eq!(err_done[0].op(), Some("done"));
    assert_eq!(
        err_done[0].header["result"],
        json!({
            "ok": false,
            "error": {
                "kind": "Rejected",
                "message": "bad change"
            }
        })
    );
    assert_eq!(err_done[0].header["stdout"], "before-err\n");
    assert_eq!(err_done[0].header["stderr"], "warn-err\n");
    assert!(err_done[0].header["fuel_used"].as_u64().unwrap() > 0);
    assert!(err_done[0].header["peak_memory_bytes"].as_u64().unwrap() > 0);
    assert!(!err_done[0].header["replay_log"]["records"].as_array().unwrap().is_empty());
    assert!(err_done[0].header["work_overlay"].is_object());
    assert!(err_done[0].header["work_overlay_diff"].is_array());

    // 3. Oversized multi-byte UTF-8 TineError message (> 64 KiB) truncated safely <= 64 KiB + "..."
    let giant_err_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let msg = "🦀".repeat(20_000);
    Err(TineError::Host(msg))
}
"#;
    let trunc_done = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "done-trunc",
        "source": giant_err_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(trunc_done[0].op(), Some("done"));
    assert_eq!(trunc_done[0].header["result"]["ok"], false);
    assert_eq!(trunc_done[0].header["result"]["error"]["kind"], "Host");
    let bounded_msg = trunc_done[0].header["result"]["error"]["message"]
        .as_str()
        .unwrap();
    assert!(bounded_msg.len() <= 64 * 1024);
    assert!(bounded_msg.ends_with("..."));
    assert!(bounded_msg.starts_with("🦀"));

    // 4. Non-Result<(), TineError> return (require_entrypoint: false) aborts with error/vm_error
    let non_res_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> i64 {
    42
}
"#;
    let vm_err = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "non-res",
        "source": non_res_src,
        "require_entrypoint": false,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(vm_err[0].op(), Some("error"));
    assert_eq!(vm_err[0].header["kind"], "vm_error");
    assert!(!srv.has_session("non-res"));

    // 5. Panic frame includes `replay_log` and `peak_memory_bytes`
    let panic_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _t = cx.clock.now().await?;
    panic!("boom-with-log");
}
"#;
    let panic_resp = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "panic-log",
        "source": panic_src,
        "record_replay_log": true,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(panic_resp[0].op(), Some("error"));
    assert_eq!(panic_resp[0].header["kind"], "panic");
    assert!(panic_resp[0].header["peak_memory_bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        panic_resp[0].header["replay_log"]["records"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn writer_thread_frame_too_large_does_not_kill_sibling_sessions() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = make_cfg(&tmp);
    cfg.frame_limits.max_frame_bytes = 4096;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let mut codec = FrameCodec::default();
    codec.limits.max_frame_bytes = 4096;
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    // Start a healthy sibling session paused on `judge.ask`.
    let sibling_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let v = cx.judge.ask(JsonValue::String("q".to_string()), vec![JudgeQuestion::noul("q1", "ok?")], None).await?;
    println!("sibling={}", v.all_yes());
    Ok(())
}
"#;
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "healthy-sib",
                "source": sibling_src,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let hc = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    assert_eq!(hc.header["session_id"], "healthy-sib");

    // Start a session whose `done` stdout exceeds `max_frame_bytes` (4096 bytes).
    let oversize_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let s = "X".repeat(8192);
    println!("{s}");
    Ok(())
}
"#;
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "oversize-s",
                "source": oversize_src,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();

    let err = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(err.op(), Some("error"));
    assert_eq!(err.header["session_id"], "oversize-s");
    assert_eq!(err.header["kind"], "frame_too_large");

    // Sibling session is completely unaffected and completes cleanly!
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "healthy-sib",
                "reply": {
                    "ok": true,
                    "value": {
                        "answers": {
                            "q1": { "id": "q1", "type": "noul", "answer": "yes", "prob": 0.99, "calibrated": true }
                        },
                        "calibrated": true,
                        "backend": "test",
                        "cached": false,
                        "latency_ms": 1
                    }
                }
            }),
            &[],
        )
        .unwrap();
    let done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["session_id"], "healthy-sib");
    assert_eq!(done.header["result"], json!({ "ok": true }));
    assert_eq!(done.header["stdout"], "sibling=true\n");

    drop(c_w);
    drop(c_r);
    handle.join().unwrap().unwrap();
}

#[test]
fn strict_reply_validation_and_zombie_session_eviction() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    // 1. Unit `agents.send`: `{"ok": true}` without `"value": null` -> bad_reply + evicted!
    let send_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let h = cx.agents.spawn(Task::new("t")).await?;
    cx.agents.send(&h, "hi".to_string()).await?;
    Ok(())
}
"#;
    let hc1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "z-send",
        "source": send_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(hc1[0].op(), Some("host_call"));
    let hc2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "z-send",
        "reply": { "ok": true, "value": { "id": "a1" } }
    })));
    assert_eq!(hc2[0].header["method"], "send");

    // Bad reply: missing `value` field
    let bad_send = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "z-send",
        "reply": { "ok": true }
    })));
    assert_eq!(bad_send[0].op(), Some("error"));
    assert_eq!(bad_send[0].header["session_id"], "z-send");
    assert_eq!(bad_send[0].header["kind"], "bad_reply");
    assert!(bad_send[0].header["message"].as_str().unwrap().contains("agents.send"));
    assert!(!srv.has_session("z-send"), "failed resume must evict session");

    let snap_after = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "z-send"
    })));
    assert_eq!(snap_after[0].header["kind"], "session_not_found");

    // 2. `vc.repo`: missing `"writable"` must NOT default to true -> bad_reply + evicted!
    let vc_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _r = cx.vc.repo("demo").await?;
    Ok(())
}
"#;
    let v1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "z-vc",
        "source": vc_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(v1[0].header["method"], "repo");
    let bad_vc = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "z-vc",
        "reply": { "ok": true, "value": {} }
    })));
    assert_eq!(bad_vc[0].op(), Some("error"));
    assert_eq!(bad_vc[0].header["kind"], "bad_reply");
    assert!(bad_vc[0].header["message"].as_str().unwrap().contains("vc.repo"));
    assert!(!srv.has_session("z-vc"));

    // 3. `agents.join_all`: length mismatch -> bad_reply + evicted!
    let join_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let h1 = cx.agents.spawn(Task::new("a")).await?;
    let h2 = cx.agents.spawn(Task::new("b")).await?;
    let _ = join_all(vec![h1, h2]).await;
    Ok(())
}
"#;
    srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "z-join",
        "source": join_src,
        "grant": {},
        "limits": {}
    })));
    srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "z-join",
        "reply": { "ok": true, "value": { "id": "a1" } }
    })));
    let j_hc = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "z-join",
        "reply": { "ok": true, "value": { "id": "a2" } }
    })));
    assert_eq!(j_hc[0].header["method"], "join_all");
    let bad_join = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "z-join",
        "reply": {
            "ok": true,
            "value": [
                { "found": true, "summary": "s", "text": "", "status": "ok", "ok": true, "data": null }
            ]
        }
    })));
    assert_eq!(bad_join[0].op(), Some("error"));
    assert_eq!(bad_join[0].header["kind"], "bad_reply");
    assert!(bad_join[0].header["message"].as_str().unwrap().contains("agents.join_all"));
    assert!(!srv.has_session("z-join"));

    // 4. Non-empty RawPayload on non-`vc.read`, plus streaming `serve` zombie eviction & sibling health
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_cfg(&tmp);
    let handle = thread::spawn(move || {
        let mut s = HostServer::new(cfg);
        s.serve(&mut s_r, &mut s_w)
    });
    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    for sid in ["stream-bad", "stream-good"] {
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "start",
                    "session_id": sid,
                    "source": vc_src,
                    "grant": {},
                    "limits": {}
                }),
                &[],
            )
            .unwrap();
        let hc = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(hc.op(), Some("host_call"));
    }

    // Send non-empty RawPayload on `vc.repo` for `stream-bad`
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "stream-bad",
                "reply": { "ok": true, "value": { "writable": true } }
            }),
            b"unexpected-bytes",
        )
        .unwrap();
    let bad_stream = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(bad_stream.op(), Some("error"));
    assert_eq!(bad_stream.header["session_id"], "stream-bad");
    assert_eq!(bad_stream.header["kind"], "bad_reply");

    // Verify `stream-bad` was evicted from `active`!
    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "snapshot", "session_id": "stream-bad" }),
            &[],
        )
        .unwrap();
    let not_found = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(not_found.header["kind"], "session_not_found");

    // Sibling `stream-good` completes cleanly!
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "stream-good",
                "reply": { "ok": true, "value": { "writable": false } }
            }),
            &[],
        )
        .unwrap();
    let good_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(good_done.op(), Some("done"));
    assert_eq!(good_done.header["session_id"], "stream-good");
    assert_eq!(good_done.header["result"], json!({ "ok": true }));

    drop(c_w);
    drop(c_r);
    handle.join().unwrap().unwrap();
}

#[test]
fn recoverable_vs_fatal_frame_handling_json_and_cbor() {
    let tmp = TempDir::new().unwrap();

    let write_raw_body = |w: &mut ChannelWriter, body: &[u8]| {
        w.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
        w.write_all(body).unwrap();
        w.flush().unwrap();
    };

    // 1. JSON stream: InvalidJson, JsonNestingExceeded, ChunkTooLarge, missing op, unknown op -> all recoverable!
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_cfg(&tmp);
    let h1 = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });
    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    // 1a. InvalidJson (preserving best-effort id/session_id!)
    let bad_json = br#"{"id":"j1","session_id":"s1","op":broken}"#;
    let mut body = Vec::new();
    body.extend_from_slice(&(bad_json.len() as u32).to_be_bytes());
    body.extend_from_slice(bad_json);
    write_raw_body(&mut c_w, &body);
    let e_json = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(e_json.op(), Some("error"));
    assert_eq!(e_json.header["kind"], "invalid_json");
    assert_eq!(e_json.header["id"], "j1");
    assert_eq!(e_json.header["session_id"], "s1");

    // 1b. ChunkTooLarge (`stream: true` > max_chunk_bytes)
    let big_chunk = codec
        .encode_frame(
            &json!({ "op": "chunk", "stream": true, "id": "chk-big", "session_id": "s2" }),
            &vec![b'a'; DEFAULT_MAX_CHUNK_BYTES + 16],
        )
        .unwrap();
    c_w.write_all(&big_chunk).unwrap();
    c_w.flush().unwrap();
    let e_chunk = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(e_chunk.op(), Some("error"));
    assert_eq!(e_chunk.header["kind"], "invalid_request");
    assert_eq!(e_chunk.header["id"], "chk-big");
    assert_eq!(e_chunk.header["session_id"], "s2");

    // 1c. Missing op & unknown op
    codec
        .write_frame(&mut c_w, &json!({ "id": "no-op", "session_id": "s3" }), &[])
        .unwrap();
    let e_noop = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(e_noop.header["kind"], "invalid_request");
    assert_eq!(e_noop.header["id"], "no-op");
    assert_eq!(e_noop.header["session_id"], "s3");

    codec
        .write_frame(&mut c_w, &json!({ "op": "mystery", "id": "unk-1" }), &[])
        .unwrap();
    let e_unk = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(e_unk.header["kind"], "invalid_request");
    assert_eq!(e_unk.header["id"], "unk-1");

    // Subsequent valid `check` still succeeds!
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "check",
                "id": "still-alive",
                "source": "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }"
            }),
            &[],
        )
        .unwrap();
    let ok_chk = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(ok_chk.op(), Some("checked"));
    assert_eq!(ok_chk.header["id"], "still-alive");
    assert_eq!(ok_chk.header["ok"], true);

    // 1d. Fatal framing error (`frame_len = 2 < 4`): sends best-effort final `error` frame and exits Err!
    c_w.write_all(&2u32.to_be_bytes()).unwrap();
    c_w.flush().unwrap();
    let fatal_frame = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(fatal_frame.op(), Some("error"));
    assert_eq!(fatal_frame.header["kind"], "framing_error");
    drop(c_w);
    drop(c_r);
    assert!(matches!(h1.join().unwrap(), Err(FrameError::InvalidFrame(_))));

    // 2. CBOR stream: InvalidCbor (indefinite-length / overlong / bad bytes) is recoverable and keeps serving!
    let ((mut c_r2, mut c_w2), (mut s_r2, mut s_w2)) = duplex_pipes();
    let cfg2 = make_cfg(&tmp);
    let h2 = thread::spawn(move || {
        let mut srv = HostServer::new(cfg2);
        srv.serve(&mut s_r2, &mut s_w2)
    });
    let mut cbor_codec = FrameCodec::default();
    cbor_codec
        .client_handshake_with_encoding(&mut c_r2, &mut c_w2, WireEncoding::Cbor)
        .unwrap();

    // Non-canonical / truncated CBOR map (`0xbf` indefinite-length map)
    let bad_cbor = [0xbfu8, 0x62, b'i', b'd', 0x62, b'c', b'1', 0xff];
    let mut cbor_body = Vec::new();
    cbor_body.extend_from_slice(&(bad_cbor.len() as u32).to_be_bytes());
    cbor_body.extend_from_slice(&bad_cbor);
    write_raw_body(&mut c_w2, &cbor_body);

    let e_cbor = cbor_codec.read_frame(&mut c_r2).unwrap();
    assert_eq!(e_cbor.op(), Some("error"));
    assert_eq!(e_cbor.header["kind"], "invalid_cbor");

    cbor_codec
        .write_frame(
            &mut c_w2,
            &json!({
                "op": "check",
                "id": "cbor-alive",
                "source": "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }"
            }),
            &[],
        )
        .unwrap();
    let cbor_ok = cbor_codec.read_frame(&mut c_r2).unwrap();
    assert_eq!(cbor_ok.op(), Some("checked"));
    assert_eq!(cbor_ok.header["id"], "cbor-alive");
    assert_eq!(cbor_ok.header["ok"], true);

    drop(c_w2);
    drop(c_r2);
    h2.join().unwrap().unwrap();
}

#[test]
fn serve_protocol_pause_snapshot_restore_flow_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let cfg = make_cfg(&tmp);
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let source = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    let _tree = cx.vc.repo("demo").await?.at("main@tip").await?;
    println!("clock={t}");
    Ok(())
}
"#;

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "demo-1",
                "source": source,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();

    let hc1 = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc1.op(), Some("host_call"));
    assert_eq!(hc1.header["capability"], "vc");
    assert_eq!(hc1.header["method"], "repo");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "demo-1",
                "reply": { "ok": true, "value": { "writable": false } }
            }),
            &[],
        )
        .unwrap();

    let hc2 = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc2.op(), Some("host_call"));
    assert_eq!(hc2.header["capability"], "vc");
    assert_eq!(hc2.header["method"], "at");

    codec
        .write_frame(&mut c_w, &json!({ "op": "snapshot", "session_id": "demo-1" }), &[])
        .unwrap();
    let snap = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(snap.op(), Some("snapshot"));
    assert!(snap.payload.starts_with(tine_snap::MAGIC));
    let meta = tine_snap::inspect(&snap.payload).unwrap();
    assert_eq!(meta.version, tine_snap::VERSION_V3);

    codec
        .write_frame(&mut c_w, &json!({ "op": "stop", "session_id": "demo-1" }), &[])
        .unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "demo-2",
                "source": source,
                "grant": {},
                "limits": {},
                "clock_ms": snap.header["clock_ms"],
                "rng_state": snap.header["rng_state"],
                "replay_log": snap.header["replay_log"],
            }),
            &snap.payload,
        )
        .unwrap();

    let hc_resumed = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc_resumed.op(), Some("host_call"));
    assert_eq!(hc_resumed.header["method"], "at");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "demo-2",
                "reply": { "ok": true, "value": { "rev": "main@1", "writable": false } }
            }),
            &[],
        )
        .unwrap();
    let done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["result"], json!({ "ok": true }));
    assert_eq!(done.header["stdout"], "clock=1700000000000\n");

    drop(c_w);
    drop(c_r);
    handle.join().unwrap().unwrap();
}

#[test]
fn phase4_serve_cbor_v2_and_json_v1_ping_call_id_resume_and_mismatch() {
    let tmp = TempDir::new().unwrap();
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let h = cx.agents.spawn(Task::new("worker")).await?;
    let rep = cx.agents.wait(&h).await?;
    let err_res = cx.agents.send(&h, "msg".to_string()).await;
    match err_res {
        Ok(()) => println!("unexpected-ok"),
        Err(e) => println!("rep={}|err={}", rep.summary(), e),
    }
    Ok(())
}
"#;

    for (encoding, expected_vsn, expected_enc_str) in [
        (WireEncoding::Cbor, 2u64, "cbor"),
        (WireEncoding::Json, 1u64, "json"),
    ] {
        let cfg = make_cfg(&tmp);
        let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
        let handle = thread::spawn(move || {
            let mut srv = HostServer::new(cfg);
            srv.serve(&mut s_r, &mut s_w)
        });

        // 1. Handshake with `op: "ping"` directly in target encoding -> `op: "pong"`
        let codec = FrameCodec {
            limits: FrameLimits::default(),
            encoding,
        };
        codec
            .write_frame(
                &mut c_w,
                &json!({ "op": "ping", "vsn": expected_vsn, "encoding": expected_enc_str, "id": "hs-ping" }),
                &[],
            )
            .unwrap();
        let hs_pong = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(hs_pong.op(), Some("pong"));
        assert_eq!(hs_pong.header["vsn"], expected_vsn);
        assert_eq!(hs_pong.header["protocol"], "eh-tine");
        assert_eq!(hs_pong.header["encoding"], expected_enc_str);
        assert_eq!(hs_pong.header["id"], "hs-ping");

        // 2. Post-handshake `ping` -> `pong`
        codec
            .write_frame(&mut c_w, &json!({ "op": "ping", "id": 7 }), &[])
            .unwrap();
        let live_pong = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(live_pong.op(), Some("pong"));
        assert_eq!(live_pong.header["id"], 7);
        assert_eq!(live_pong.header["encoding"], expected_enc_str);

        // 3. `start_session` -> monotonic `call_id`, mismatch preservation, canonical `resume`
        let sid = format!("sess-{expected_enc_str}");
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "start_session",
                    "session_id": sid,
                    "source": src,
                    "grant": { "allow_agents": true },
                    "limits": {}
                }),
                &[],
            )
            .unwrap();

        // Call 1: agents.spawn -> `call-1`
        let hc1 = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(hc1.op(), Some("host_call"), "unexpected hc1: {:?}", hc1.header);
        assert_eq!(hc1.header["call_id"], "call-1");
        assert_eq!(hc1.header["method"], "spawn");

        // Wrong call_id -> recoverable `call_id_mismatch`, session & pending call preserved!
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "resume",
                    "session_id": sid,
                    "call_id": "call-999",
                    "id": "bad-cid",
                    "ok": true,
                    "result": { "id": "a1" }
                }),
                &[],
            )
            .unwrap();
        let mismatch = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(mismatch.op(), Some("error"));
        assert_eq!(mismatch.header["kind"], "call_id_mismatch");
        assert_eq!(mismatch.header["id"], "bad-cid");

        // Retry with matching `call-1`
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "resume",
                    "session_id": sid,
                    "call_id": "call-1",
                    "ok": true,
                    "result": { "id": "a1" }
                }),
                &[],
            )
            .unwrap();

        // Call 2: agents.wait -> `call-2`
        let hc2 = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(hc2.op(), Some("host_call"));
        assert_eq!(hc2.header["call_id"], "call-2");
        assert_eq!(hc2.header["method"], "wait");
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "resume",
                    "session_id": sid,
                    "call_id": "call-2",
                    "ok": true,
                    "result": { "found": true, "summary": "done", "text": "x", "status": "completed", "ok": true, "data": null }
                }),
                &[],
            )
            .unwrap();

        // Call 3: agents.send -> `call-3`, send canonical string `error`
        let hc3 = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(hc3.op(), Some("host_call"));
        assert_eq!(hc3.header["call_id"], "call-3");
        assert_eq!(hc3.header["method"], "send");
        codec
            .write_frame(
                &mut c_w,
                &json!({
                    "op": "resume",
                    "session_id": sid,
                    "call_id": "call-3",
                    "ok": false,
                    "error": "worker inbox full"
                }),
                &[],
            )
            .unwrap();

        let done = codec.read_frame(&mut c_r).unwrap();
        assert_eq!(done.op(), Some("done"));
        let stdout = done.header["stdout"].as_str().unwrap();
        assert!(stdout.contains("rep=done|err="), "stdout={stdout}");
        assert!(stdout.contains("worker inbox full"), "stdout={stdout}");

        drop(c_w);
        drop(c_r);
        handle.join().unwrap().unwrap();
    }
}

#[test]
fn phase4_live_server_fuel_and_memory_exhausted_snapshot_restore_recovery() {
    let tmp = TempDir::new().unwrap();

    // Part A: `fuel_exhausted` -> direct `resume` rejected cleanly -> `snapshot` -> `stop_session` -> `restore` -> `done`!
    let fuel_src = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let mut acc = 0;
    let mut i = 0;
    while i < 40 {
        acc = acc + i * 3 + 1;
        if i % 10 == 0 {
            println!("step={i}:{acc}");
        }
        i = i + 1;
    }
    println!("final={acc}");
    Ok(())
}
"#;
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_cfg(&tmp);
    let handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let mut codec = FrameCodec::default();
    codec
        .client_handshake_with_encoding(&mut c_r, &mut c_w, WireEncoding::Cbor)
        .unwrap();

    // Baseline uninterrupted stdout
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "session_id": "fuel-base",
                "source": fuel_src,
                "grant": {},
                "limits": { "fuel_limit": 100000 }
            }),
            &[],
        )
        .unwrap();
    let base_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(base_done.op(), Some("done"));
    let expected_fuel_stdout = base_done.header["stdout"].as_str().unwrap().to_string();

    // Tight fuel limit -> `fuel_exhausted` (`recoverable: true`)
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "session_id": "fuel-tight",
                "source": fuel_src,
                "grant": {},
                "limits": { "fuel_limit": 80 }
            }),
            &[],
        )
        .unwrap();
    let lim_fuel = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(lim_fuel.op(), Some("limit"));
    assert_eq!(lim_fuel.header["session_id"], "fuel-tight");
    assert_eq!(lim_fuel.header["kind"], "fuel_exhausted");
    assert_eq!(lim_fuel.header["recoverable"], true);

    // Direct `resume` while limit-exhausted must return recoverable error without dropping session
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "fuel-tight",
                "ok": true,
                "result": null
            }),
            &[],
        )
        .unwrap();
    let resume_err = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(resume_err.op(), Some("error"));
    assert_eq!(resume_err.header["kind"], "limit_exhausted");

    // `snapshot` on retained session succeeds!
    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "snapshot", "session_id": "fuel-tight" }),
            &[],
        )
        .unwrap();
    let fuel_snap = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(fuel_snap.op(), Some("snapshot"));

    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "stop_session", "session_id": "fuel-tight" }),
            &[],
        )
        .unwrap();

    // `restore` with raised `fuel_limit` resumes transparently to completion with bit-exact stdout!
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "fuel-recovered",
                "source": fuel_src,
                "grant": {},
                "limits": { "fuel_limit": 100000 },
                "clock_ms": fuel_snap.header["clock_ms"],
                "rng_state": fuel_snap.header["rng_state"]
            }),
            &fuel_snap.payload,
        )
        .unwrap();
    let fuel_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(fuel_done.op(), Some("done"));
    assert_eq!(fuel_done.header["stdout"], expected_fuel_stdout);

    // Part B: `mem_exhausted` -> `snapshot` -> `stop_session` -> `restore` with raised `mem_bytes` -> `done`!
    let mem_src = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let mut items = Vec::new();
    let mut i = 0;
    while i < 60 {
        items.push(format!("item-{i:02}"));
        i = i + 1;
    }
    println!("len={};first={};last={}", items.len(), items[0], items[items.len() - 1]);
    Ok(())
}
"#;
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "session_id": "mem-base",
                "source": mem_src,
                "grant": {},
                "limits": { "mem_bytes": 1048576 }
            }),
            &[],
        )
        .unwrap();
    let mem_base_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(mem_base_done.op(), Some("done"));
    let expected_mem_stdout = mem_base_done.header["stdout"].as_str().unwrap().to_string();

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "session_id": "mem-tight",
                "source": mem_src,
                "grant": {},
                "limits": { "mem_bytes": 1200 }
            }),
            &[],
        )
        .unwrap();
    let lim_mem = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(lim_mem.op(), Some("limit"));
    assert_eq!(lim_mem.header["session_id"], "mem-tight");
    assert_eq!(lim_mem.header["kind"], "mem_exhausted");
    assert_eq!(lim_mem.header["recoverable"], true);

    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "snapshot", "session_id": "mem-tight" }),
            &[],
        )
        .unwrap();
    let mem_snap = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(mem_snap.op(), Some("snapshot"));

    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "stop_session", "session_id": "mem-tight" }),
            &[],
        )
        .unwrap();

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "mem-recovered",
                "source": mem_src,
                "grant": {},
                "limits": { "mem_bytes": 1048576 },
                "clock_ms": mem_snap.header["clock_ms"],
                "rng_state": mem_snap.header["rng_state"]
            }),
            &mem_snap.payload,
        )
        .unwrap();
    let mem_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(mem_done.op(), Some("done"));
    assert_eq!(mem_done.header["stdout"], expected_mem_stdout);

    drop(c_w);
    drop(c_r);
    handle.join().unwrap().unwrap();
}

#[test]
fn a3_vc_commit_wire_payload_split_snapshot_restore_and_replay_host() {
    let tmp = TempDir::new().unwrap();
    let blob_dir = tmp.path().join("blobs");

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![
            VcEdit { path: "src/add.bin".to_string(), content: Some(vec![10, 20, 30, 40]) },
            VcEdit { path: "src/drop.txt".to_string(), content: None },
            VcEdit { path: "src/empty.bin".to_string(), content: Some(Vec::new()) },
        ],
        description: "a3 commit".to_string(),
    }).await?;
    println!("rev={}", rev.rev_id);
    Ok(())
}
"#;

    // 1. Run with `vc_replay_by_object_id = false`: start -> pause on vc.commit -> snapshot -> restore -> done -> ReplayHost!
    let mut cfg1 = make_cfg(&tmp);
    cfg1.vc_replay_by_object_id = false;
    let mut srv1 = HostServer::new(cfg1);

    let mut cur = srv1
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "a3-1",
            "source": src,
            "record_replay_log": true,
            "grant": { "vc": { "repos": ["billing"], "ro": ["."], "rw": ["src"] } },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();

    for reply in [
        json!({ "ok": true, "value": { "writable": true } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
    ] {
        assert_eq!(cur.op(), Some("host_call"));
        cur = srv1
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "a3-1",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }

    // Now paused on `vc.commit`! Verify wire split: non-null edits use content_offset/len + payload; null edit preserved.
    assert_eq!(cur.op(), Some("host_call"));
    assert_eq!(cur.header["capability"], "vc");
    assert_eq!(cur.header["method"], "commit");
    assert_eq!(cur.payload, vec![10, 20, 30, 40]);
    let edits = cur.header["args"]["edits"].as_array().unwrap();
    assert_eq!(edits.len(), 3);
    assert!(edits[0].get("content").is_none());
    assert_eq!(edits[0]["content_offset"], 0);
    assert_eq!(edits[0]["content_len"], 4);
    assert_eq!(edits[1]["content"], JsonValue::Null);
    assert!(edits[1].get("content_offset").is_none());
    assert!(edits[2].get("content").is_none());
    assert_eq!(edits[2]["content_offset"], 4);
    assert_eq!(edits[2]["content_len"], 0);

    // Snapshot WHILE paused on `vc.commit` and restore into a brand-new HostServer!
    let snap = srv1
        .handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "session_id": "a3-1"
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap.op(), Some("snapshot"));

    let mut cfg2 = make_cfg(&tmp);
    cfg2.vc_replay_by_object_id = false;
    let mut srv2 = HostServer::new(cfg2);
    let restored_hc = srv2
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "a3-2",
                "source": src,
                "record_replay_log": true,
                "grant": { "vc": { "repos": ["billing"], "ro": ["."], "rw": ["src"] } },
                "limits": {},
                "clock_ms": snap.header["clock_ms"],
                "rng_state": snap.header["rng_state"],
                "replay_log": snap.header["replay_log"],
            }),
            snap.payload.clone(),
        ))
        .into_iter()
        .next()
        .unwrap();

    // Restored host_call MUST STILL carry full RawPayload bytes (Zero Snapshot V3 data loss!).
    assert_eq!(restored_hc.op(), Some("host_call"));
    assert_eq!(restored_hc.header["method"], "commit");
    assert_eq!(restored_hc.payload, vec![10, 20, 30, 40]);
    assert_eq!(restored_hc.header["args"]["edits"][0]["content_len"], 4);

    let done = srv2
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "a3-2",
            "reply": { "ok": true, "value": { "change_id": "c1", "rev_id": "r:a3" } }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "rev=r:a3\n");

    // Verify canonical ReplayHost log replays in default `Vm` (without `set_binary_vc_payload`).
    let log: HostCallLog = serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    let checked = check_source(src, CheckOptions::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let mut replay_vm = Vm::new_with_profile(bc.clone(), CapProfile::WOT, false, VmLimits::default()).unwrap();
    let replay_host = ReplayHost::new(log);
    assert!(matches!(replay_vm.run_with_backend(&replay_host), VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, "rev=r:a3\n");
    assert!(replay_host.is_exhausted());

    // 2. Also verify `vc_replay_by_object_id = true` compacts vc.commit & hydrates via `hydrate_vc_replay_log`.
    let mut cfg3 = make_cfg(&tmp);
    cfg3.blob_store_dir = Some(blob_dir.clone());
    cfg3.vc_replay_by_object_id = true;
    let mut srv3 = HostServer::new(cfg3);
    let mut cur3 = srv3
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "a3-oid",
            "source": src,
            "grant": { "vc": { "repos": ["billing"], "ro": ["."], "rw": ["src"] } },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    for reply in [
        json!({ "ok": true, "value": { "writable": true } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
        json!({ "ok": true, "value": { "change_id": "c1", "rev_id": "r:oid" } }),
    ] {
        assert_eq!(cur3.op(), Some("host_call"));
        cur3 = srv3
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "a3-oid",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur3.op(), Some("done"));
    let compact_log: HostCallLog = serde_json::from_value(cur3.header["replay_log"].clone()).unwrap();
    let commit_rec = compact_log
        .records
        .iter()
        .find(|r| r.capability == "vc" && r.method == "commit")
        .unwrap();
    assert!(commit_rec.args["edits"][0]["content_object_id"].as_str().is_some());
    assert!(commit_rec.args["edits"][0]["content"].is_null());

    let store = FsBlobStore::new(blob_dir);
    let hydrated = hydrate_vc_replay_log(&compact_log, &store).unwrap();
    let mut replay_vm2 = Vm::new_with_profile(bc, CapProfile::WOT, false, VmLimits::default()).unwrap();
    let replay_host2 = ReplayHost::new(hydrated);
    assert!(matches!(replay_vm2.run_with_backend(&replay_host2), VmOutcome::Finished(_)));
    assert_eq!(replay_vm2.stdout, "rev=r:oid\n");
    assert!(replay_host2.is_exhausted());
}

#[test]
fn c1_clock_now_and_resume_reject_u64_above_i64_max() {
    use tine_host::local_caps::{LocalCaps, LocalCapsConfig};
    use tine_std::error::TineError;
    use tine_std::host::HostRequest;
    use tine_std::json::Value as TineJsonValue;

    // 1. LocalCaps clock.now fails cleanly when clock_ms > i64::MAX (no negative wrap).
    let mut caps = LocalCaps::new(LocalCapsConfig {
        clock_seed: (i64::MAX as u64) + 1,
        ..LocalCapsConfig::default()
    })
    .unwrap();
    let err = caps
        .dispatch(&HostRequest {
            capability: "clock".to_string(),
            method: "now".to_string(),
            args: TineJsonValue::Null,
        })
        .unwrap_err();
    assert!(matches!(err, TineError::InvalidInput(_)), "got {err:?}");
    assert_eq!(caps.clock_ms(), (i64::MAX as u64) + 1);

    // 2. HostServer resume rejects u64 > i64::MAX inside integer reply fields before recording replay_log.
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));
    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _t = cx.clock.now().await?;
    let tree = cx.vc.repo("r").await?.at("main").await?;
    let st = tree.stat("f.bin").await?;
    println!("size={}", st.size);
    Ok(())
}
"#;
    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "c1-u64",
            "source": src,
            "record_replay_log": true,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    for reply in [
        json!({ "ok": true, "value": { "writable": false } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
    ] {
        cur = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "c1-u64",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur.op(), Some("host_call"));
    assert_eq!(cur.header["method"], "stat");

    let snap_before = srv
        .handle_frame(&RawFrame::json(json!({ "op": "snapshot", "session_id": "c1-u64" })))
        .into_iter()
        .next()
        .unwrap();
    let log_before: HostCallLog =
        serde_json::from_value(snap_before.header["replay_log"].clone()).unwrap();
    assert_eq!(log_before.records.len(), 3); // clock.now, vc.repo, vc.at

    // Send u64::MAX in `vc.stat.size` -> `TineJsonValue` validation rejects as `bad_reply`!
    let bad = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "c1-u64",
            "reply": { "ok": true, "value": { "kind": "file", "size": u64::MAX, "executable": false } }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(bad.op(), Some("error"));
    assert_eq!(bad.header["kind"], "bad_reply");
    assert!(!srv.has_session("c1-u64"));
}

#[test]
fn d1_agents_spawn_profile_escalation_and_vc_repo_check() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    // 1. Parent under `wot` cannot spawn child with `all`, `repo`, or invalid profile; `pure` / `wot-ro` ok.
    let src_wot = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let e_all = matches!(
        cx.agents.spawn(Task::new("widen-all").profile("all")).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_repo = matches!(
        cx.agents.spawn(Task::new("widen-repo").profile("repo")).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_bad = matches!(
        cx.agents.spawn(Task::new("bad-tok").profile("bogus_cap")).await,
        Err(TineError::PermissionDenied(_))
    );
    let h = cx.agents.spawn(Task::new("ok-pure").profile("pure")).await?;
    println!("wot_checks={e_all},{e_repo},{e_bad},{}", h.id());
    Ok(())
}
"#;
    let hc = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d1-wot",
            "source": src_wot,
            "grant": { "profile": "wot" },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    assert_eq!(hc.header["capability"], "agents");
    assert_eq!(hc.header["method"], "spawn");
    assert_eq!(hc.header["args"]["prompt"], "ok-pure");
    assert_eq!(hc.header["args"]["profile"], "pure");

    let done = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "d1-wot",
            "reply": { "ok": true, "value": { "id": "child-pure" } }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "wot_checks=true,true,true,child-pure\n");

    // 2. Parent under `wot-ro` rejects `vc-write` / `wot` profile escalation in agents.spawn,
    //    AND enforces `vc_grant.repos` on `vc` spawn grants (including root="." status and writable submit).
    let src_ro = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let e_vc_write = matches!(
        cx.agents.spawn(Task::new("widen-vcw").profile("vc-write")).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_wot = matches!(
        cx.agents.spawn(Task::new("widen-wot").profile("wot")).await,
        Err(TineError::PermissionDenied(_))
    );
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let root_ro = tree.read_only();
    let h = cx.agents.spawn(Task::new("ok-ro-grant").profile("wot-ro").grant(root_ro)).await?;
    println!("ro_checks={e_vc_write},{e_wot},{}", h.id());
    Ok(())
}
"#;
    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d1-ro",
            "source": src_ro,
            "grant": {
                "profile": "wot-ro",
                "vc": { "repos": ["billing"], "ro": ["."] }
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    for reply in [
        json!({ "ok": true, "value": { "writable": false } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
    ] {
        assert_eq!(cur.op(), Some("host_call"));
        cur = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "d1-ro",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur.op(), Some("host_call"));
    assert_eq!(cur.header["method"], "spawn");
    assert_eq!(cur.header["args"]["prompt"], "ok-ro-grant");
    let done_ro = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "d1-ro",
            "reply": { "ok": true, "value": { "id": "child-ro" } }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done_ro.op(), Some("done"));
    assert_eq!(done_ro.header["stdout"], "ro_checks=true,true,child-ro\n");

    // 3. `vc` spawn grant with wrong repo in `vc_grant.repos` is rejected before reaching brain.
    let src_bad_vc = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let e_wrong = matches!(
        cx.agents.spawn(
            Task::new("bad-vc-grant").grant(Grant::Vc {
                repo: "other_repo".to_string(),
                rev: Some("main@1".to_string()),
                root: "src".to_string(),
                writable: false,
            })
        ).await,
        Err(TineError::PermissionDenied(_))
    );
    println!("wrong_repo={e_wrong}");
    Ok(())
}
"#;
    let done_bad = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d1-bad-vc",
            "source": src_bad_vc,
            "grant": {
                "profile": "wot-ro",
                "vc": { "repos": ["billing"], "ro": ["."] }
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done_bad.op(), Some("done"));
    assert_eq!(done_bad.header["stdout"], "wrong_repo=true\n");
}

#[test]
fn d2_restore_narrows_cap_profile_and_central_router_gates_all_9_caps() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::write(repo_dir.join("a.txt"), "repo-a").unwrap();
    std::fs::write(work_dir.join("w.txt"), "work-w").unwrap();

    // Start under `all` + `allow_exec: true`, extract handles BEFORE pausing on `agents.spawn`,
    // then snapshot and restore with narrowed profiles (`wot-ro`, `pure`, `allow_exec: false`).
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let repo_h = &cx.repo;
    let work_h = &cx.work;
    let exec_h = &cx.exec;
    let judge_h = &cx.judge;
    let tr_h = &cx.transcript;
    let clock_h = &cx.clock;
    let rand_h = &cx.rand;
    let vc_tree = cx.vc.repo("r").await?.at("main@tip").await?;
    let t0 = clock_h.now().await?;

    let h = cx.agents.spawn(Task::new("pause")).await?;
    let _rep = cx.agents.wait(&h).await?;

    // Post-restore checks using previously held handles:
    let e_commit = matches!(
        vc_tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: "src/x.rs".to_string(), content: Some(b"x".to_vec()) }],
            description: "commit".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_repo = matches!(repo_h.read_to_string("a.txt").await, Err(TineError::PermissionDenied(_)));
    let e_work = matches!(work_h.read_to_string("w.txt").await, Err(TineError::PermissionDenied(_)));
    let e_exec = matches!(exec_h.run("echo 1", None).await, Err(TineError::PermissionDenied(_)));
    let e_judge = matches!(
        judge_h.ask(JsonValue::String("q".into()), vec![JudgeQuestion::noul("q1", "ok?")], None).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_tr = matches!(tr_h.read().await, Err(TineError::PermissionDenied(_)));
    let e_vc_read = matches!(vc_tree.read("a.txt").await, Err(TineError::PermissionDenied(_)));
    let t1 = clock_h.now().await?;
    let _r1 = rand_h.u64().await?;
    println!("post={t0}:{t1}:rand_ok:{e_commit},{e_repo},{e_work},{e_exec},{e_judge},{e_tr},{e_vc_read}");
    // Under `pure`, `cx.clock` remains active in `CapEntry::Cx` as well:
    let _t2 = cx.clock.now().await?;
    Ok(())
}
"#;

    let mut srv = HostServer::new(make_cfg(&tmp));
    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d2-orig",
            "source": src,
            "grant": {
                "profile": "all",
                "repo_dir": &repo_dir,
                "work_dir": &work_dir,
                "allow_exec": true,
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    for reply in [
        json!({ "ok": true, "value": { "writable": true } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
    ] {
        cur = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "d2-orig",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur.op(), Some("host_call"));
    assert_eq!(cur.header["method"], "spawn");

    let snap = srv
        .handle_frame(&RawFrame::json(json!({ "op": "snapshot", "session_id": "d2-orig" })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap.op(), Some("snapshot"));

    // Restore under `pure` (ONLY `clock` and `rand` allowed) AND `allow_exec: false`!
    // Pending `agents.spawn` from `d2-orig` is immediately rejected by `pure` before dispatch.
    let cur_pure = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "d2-pure",
                "bytecode_hash": snap.header["bytecode_hash"],
                "grant": {
                    "profile": "pure",
                    "work_dir": &work_dir,
                    "allow_exec": false
                },
                "limits": {},
                "clock_ms": snap.header["clock_ms"],
                "rng_state": snap.header["rng_state"],
                "replay_log": snap.header["replay_log"],
            }),
            snap.payload.clone(),
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(cur_pure.op(), Some("done"));
    assert_eq!(cur_pure.header["result"]["ok"], false);
    assert_eq!(cur_pure.header["result"]["error"]["kind"], "PermissionDenied");

    // Also test a `pure` restore where `agents.wait` is matched rather than `?`-propagated, so all 7 other caps are checked post-restore!
    let src_non_fatal = src
        .replace(
            "let _rep = cx.agents.wait(&h).await?;",
            "let e_wait = matches!(cx.agents.wait(&h).await, Err(TineError::PermissionDenied(_)));",
        )
        .replace(
            "println!(\"post=",
            "println!(\"wait={e_wait};post=",
        );
    let mut cur2 = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d2-orig2",
            "source": src_non_fatal,
            "grant": {
                "profile": "all",
                "repo_dir": &repo_dir,
                "work_dir": &work_dir,
                "allow_exec": true,
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(cur2.header["op"], "host_call");
    for reply in [
        json!({ "ok": true, "value": { "writable": true } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
        json!({ "ok": true, "value": { "id": "a1" } }),
    ] {
        cur2 = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "d2-orig2",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(cur2.header["op"], "host_call");
    }
    assert_eq!(cur2.header["capability"], "agents");
    assert_eq!(cur2.header["method"], "wait");
    let snap2 = srv
        .handle_frame(&RawFrame::json(json!({ "op": "snapshot", "session_id": "d2-orig2" })))
        .into_iter()
        .next()
        .unwrap();

    // Restore paused at `agents.wait`: under `pure`, `agents.wait` + all 6 non-clock/rand caps are blocked,
    // even when `work_dir` is supplied in grant (because `profile` lacks `WORK`), while `clock` & `rand` succeed.
    let done2 = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "d2-pure2",
                "bytecode_hash": snap2.header["bytecode_hash"],
                "grant": {
                    "profile": "pure",
                    "work_dir": &work_dir,
                    "allow_exec": false
                },
                "limits": {},
                "clock_ms": snap2.header["clock_ms"],
                "rng_state": snap2.header["rng_state"],
                "replay_log": snap2.header["replay_log"],
            }),
            snap2.payload.clone(),
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done2.op(), Some("done"));
    assert_eq!(done2.header["result"]["ok"], true);
    assert_eq!(
        done2.header["stdout"],
        "wait=true;post=1700000000000:1700000000001:rand_ok:true,true,true,true,true,true,true\n"
    );

    // Restoring under `profile: "none"` disables `clock` too (`PermissionDenied`)!
    let done_none = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "d2-none",
                "bytecode_hash": snap2.header["bytecode_hash"],
                "grant": { "profile": "none" },
                "limits": {},
                "clock_ms": snap2.header["clock_ms"],
                "rng_state": snap2.header["rng_state"],
                "replay_log": snap2.header["replay_log"],
            }),
            snap2.payload.clone(),
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done_none.op(), Some("done"));
    assert_eq!(done_none.header["result"]["ok"], false);
    assert_eq!(done_none.header["result"]["error"]["kind"], "PermissionDenied");

    // Restoring under `profile: "clock"` lets `clock` proceed and blocks `rand`!
    let done_clock_only = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "d2-clock-only",
                "bytecode_hash": snap2.header["bytecode_hash"],
                "grant": { "profile": "clock" },
                "limits": {},
                "clock_ms": snap2.header["clock_ms"],
                "rng_state": snap2.header["rng_state"],
                "replay_log": snap2.header["replay_log"],
            }),
            snap2.payload.clone(),
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done_clock_only.op(), Some("done"));
    assert_eq!(done_clock_only.header["result"]["ok"], false);
    assert_eq!(done_clock_only.header["result"]["error"]["kind"], "PermissionDenied");
    assert!(
        done_clock_only.header["result"]["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("rand"),
        "expected rand PermissionDenied, got: {:?}",
        done_clock_only.header
    );

    // Verify `attenuate_restored_vm_caps` also disables `CapEntry::Cx` slots directly on restore!
    let src_post_cx = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let h = cx.agents.spawn(Task::new("p")).await?;
    let _ = cx.agents.wait(&h).await;
    let _ = cx.clock.now().await?;
    Ok(())
}
"#;
    let hc_cx = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d2-cx-orig",
            "source": src_post_cx,
            "grant": { "profile": "all" },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc_cx.op(), Some("host_call"));
    let hc_cx2 = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "d2-cx-orig",
            "reply": { "ok": true, "value": { "id": "a1" } }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc_cx2.header["method"], "wait");
    let snap_cx = srv
        .handle_frame(&RawFrame::json(json!({ "op": "snapshot", "session_id": "d2-cx-orig" })))
        .into_iter()
        .next()
        .unwrap();
    let err_cx = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "d2-cx-none",
                "bytecode_hash": snap_cx.header["bytecode_hash"],
                "grant": { "profile": "none" },
                "limits": {},
                "clock_ms": snap_cx.header["clock_ms"],
                "rng_state": snap_cx.header["rng_state"],
                "replay_log": snap_cx.header["replay_log"],
            }),
            snap_cx.payload,
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(err_cx.op(), Some("error"));
    assert_eq!(err_cx.header["kind"], "vm_error");
    assert!(
        err_cx.header["message"]
            .as_str()
            .unwrap_or("")
            .contains("cx.clock"),
        "expected disabled cx.clock error, got: {:?}",
        err_cx.header
    );
}

#[test]
fn d5_max_time_ms_overflow_returns_invalid_request() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));
    let src = "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }\n";

    let err_start = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "id": "d5-start",
            "session_id": "d5-s",
            "source": src,
            "grant": {},
            "limits": { "max_time_ms": u64::MAX }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(err_start.op(), Some("error"));
    assert_eq!(err_start.header["kind"], "invalid_request");
    assert_eq!(err_start.header["id"], "d5-start");

    // Also on restore!
    let wait_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.transcript.read().await?;
    Ok(())
}
"#;
    let hc = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d5-base",
            "source": wait_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    let snap = srv
        .handle_frame(&RawFrame::json(json!({ "op": "snapshot", "session_id": "d5-base" })))
        .into_iter()
        .next()
        .unwrap();
    let err_restore = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "id": "d5-restore",
                "session_id": "d5-r",
                "source": wait_src,
                "grant": {},
                "limits": { "max_time_ms": u64::MAX }
            }),
            snap.payload,
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(err_restore.op(), Some("error"));
    assert_eq!(err_restore.header["kind"], "invalid_request");
    assert_eq!(err_restore.header["id"], "d5-restore");
}

#[test]
fn d6_max_sessions_stop_validation_module_get_cancel_and_same_id_race() {
    let tmp = TempDir::new().unwrap();

    // 1. `max_sessions` enforcement + missing/empty `session_id` on `stop` in `handle_frame`.
    let mut cfg = make_cfg(&tmp);
    cfg.max_sessions = 2;
    let mut srv = HostServer::new(cfg);

    let pause_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.transcript.read().await?;
    Ok(())
}
"#;
    for sid in ["m1", "m2"] {
        let f = srv.handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": sid,
            "source": pause_src,
            "grant": {},
            "limits": {}
        })));
        assert_eq!(f[0].op(), Some("host_call"));
    }
    let m3 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "id": "m3-id",
        "session_id": "m3",
        "source": pause_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(m3[0].op(), Some("error"));
    assert_eq!(m3[0].header["kind"], "too_many_sessions");
    assert_eq!(m3[0].header["id"], "m3-id");

    // Missing or empty `session_id` on `stop` / `stop_session` returns `invalid_request`.
    for bad_stop in [
        json!({ "op": "stop", "id": "st-missing" }),
        json!({ "op": "stop_session", "id": "st-empty", "session_id": "" }),
        json!({ "op": "stop", "id": "st-int", "session_id": 123 }),
    ] {
        let res = srv.handle_frame(&RawFrame::json(bad_stop));
        assert_eq!(res[0].op(), Some("error"));
        assert_eq!(res[0].header["kind"], "invalid_request");
    }

    // 2. Streaming `serve`: `max_sessions`, `stop` missing `session_id`, `module_get` cancel, and `stop_session` + immediate `start_session` same-ID race!
    let mut stream_cfg = make_cfg(&tmp);
    stream_cfg.max_sessions = 2;
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let handle = thread::spawn(move || {
        let mut s = HostServer::new(stream_cfg);
        s.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    // Missing/empty session_id on `stop` in stream
    codec
        .write_frame(&mut c_w, &json!({ "op": "stop_session", "id": "bad-stop", "session_id": "" }), &[])
        .unwrap();
    let bad_stop_resp = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(bad_stop_resp.op(), Some("error"));
    assert_eq!(bad_stop_resp.header["kind"], "invalid_request");
    assert_eq!(bad_stop_resp.header["id"], "bad-stop");

    // `module_get` wait cancelled cleanly by `stop` without sending `module_reply`!
    let mod_prog = r#"
use tine_std::prelude::*;
use lib::never_sent::f;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", f());
    Ok(())
}
"#;
    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "start", "session_id": "mod-wait", "source": mod_prog, "grant": {}, "limits": {} }),
            &[],
        )
        .unwrap();
    let mget = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(mget.op(), Some("module_get"));
    assert_eq!(mget.header["name"], "never_sent");
    codec
        .write_frame(&mut c_w, &json!({ "op": "stop", "session_id": "mod-wait" }), &[])
        .unwrap();

    // `stop_session` + immediate `start_session` same-ID race on a spinning VM!
    let spin_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut x = 0i64;
    loop { x = x.wrapping_add(1); }
    Ok(())
}
"#;
    let fast_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("fast-restarted");
    Ok(())
}
"#;
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "session_id": "race-id",
                "source": spin_src,
                "grant": {},
                "limits": { "max_fuel": 100_000_000_000u64 }
            }),
            &[],
        )
        .unwrap();
    thread::sleep(Duration::from_millis(15));
    codec
        .write_frame(&mut c_w, &json!({ "op": "stop_session", "session_id": "race-id" }), &[])
        .unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start_session",
                "id": "race-new",
                "session_id": "race-id",
                "source": fast_src,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let restarted = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(restarted.op(), Some("done"));
    assert_eq!(restarted.header["session_id"], "race-id");
    assert_eq!(restarted.header["id"], "race-new");
    assert_eq!(restarted.header["stdout"], "fast-restarted\n");

    drop(c_w);
    drop(c_r);
    handle.join().unwrap().unwrap();
}

#[test]
fn d7_flat_resume_rejects_missing_result_and_preserves_vc_read_payload_fields() {
    let tmp = TempDir::new().unwrap();
    let blob_dir = tmp.path().join("blobs");
    let mut cfg = make_cfg(&tmp);
    cfg.blob_store_dir = Some(blob_dir);
    cfg.vc_replay_by_object_id = true;
    let mut srv = HostServer::new(cfg);

    // 1. Flat resume `{ "op": "resume", "session_id": ..., "ok": true }` (missing result/value) fails closed!
    let send_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let h = cx.agents.spawn(Task::new("t")).await?;
    cx.agents.send(&h, "hi".to_string()).await?;
    Ok(())
}
"#;
    let hc1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "d7-flat-unit",
        "source": send_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(hc1[0].header["method"], "spawn");
    let hc2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "d7-flat-unit",
        "ok": true,
        "result": { "id": "a1" }
    })));
    assert_eq!(hc2[0].header["method"], "send");

    let bad = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "d7-flat-unit",
        "ok": true
    })));
    assert_eq!(bad[0].op(), Some("error"));
    assert_eq!(bad[0].header["kind"], "bad_reply");
    assert!(!srv.has_session("d7-flat-unit"));

    // 2. Flat `vc.read` resume with top-level `"bytes_in_payload": true` & `"object_id"` preserves fields!
    let payload = b"flat-vc-read-bytes".to_vec();
    let oid = format!("blake3:{}", blake3::hash(&payload).to_hex());
    let vc_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("r").await?.at("main").await?;
    let bs = tree.read("a.bin").await?;
    println!("len={}", bs.len());
    Ok(())
}
"#;
    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d7-vc-read",
            "source": vc_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    for reply in [
        json!({ "ok": true, "value": { "writable": false } }),
        json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
    ] {
        cur = srv
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "d7-vc-read",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(cur.header["method"], "read");
    let done = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "resume",
                "session_id": "d7-vc-read",
                "ok": true,
                "bytes_in_payload": true,
                "object_id": oid
            }),
            payload.clone(),
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done.op(), Some("done"), "unexpected frame: {done:?}");
    assert_eq!(done.header["stdout"], format!("len={}\n", payload.len()));
    let log: HostCallLog = serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    let read_rec = log
        .records
        .iter()
        .find(|r| r.capability == "vc" && r.method == "read")
        .unwrap();
    assert_eq!(read_rec.result.as_ref().unwrap()["object_id"].as_str(), Some(oid.as_str()));
}

#[test]
fn d8_join_cap_reply_limit_does_not_duplicate_replay_log() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    // Use `join_all` with a capability future (`cx.transcript.read()`) so `JoinCapReply` decodes
    // the reply string inside `resume_reply_step`.
    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let f1 = cx.transcript.read();
    let out = join_all(vec![f1]).await;
    let turns = out[0].as_ref().unwrap();
    println!("turns={},parts={}", turns.len(), turns[0].parts.len());
    Ok(())
}
"#;
    let hc = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "d8-tight",
            "source": src,
            "record_replay_log": true,
            "grant": {},
            "limits": { "max_memory_bytes": 4096 }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    assert_eq!(hc.header["capability"], "transcript");
    assert_eq!(hc.header["method"], "read");

    let big_reply = json!([{ "id": "t1", "role": "user", "parts": ["Z".repeat(8192)] }]);
    let lim = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "d8-tight",
            "reply": { "ok": true, "value": big_reply.clone() }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(lim.op(), Some("limit"));
    assert_eq!(lim.header["kind"], "mem_exhausted");
    assert_eq!(lim.header["recoverable"], true);

    let snap = srv
        .handle_frame(&RawFrame::json(json!({ "op": "snapshot", "session_id": "d8-tight" })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap.op(), Some("snapshot"));
    let mid_log: HostCallLog = serde_json::from_value(snap.header["replay_log"].clone()).unwrap();
    assert!(
        mid_log.records.is_empty(),
        "failed JoinCapReply must NOT record transcript.read yet: {mid_log:?}"
    );

    // Restore with raised memory limit -> re-emits `transcript.read` -> resume succeeds -> exactly 1 record!
    let restored_hc = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "d8-recovered",
                "source": src,
                "record_replay_log": true,
                "grant": {},
                "limits": { "max_memory_bytes": 1048576 },
                "clock_ms": snap.header["clock_ms"],
                "rng_state": snap.header["rng_state"],
                "replay_log": snap.header["replay_log"],
            }),
            snap.payload,
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(restored_hc.op(), Some("host_call"));
    assert_eq!(restored_hc.header["method"], "read");

    let done = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "d8-recovered",
            "reply": { "ok": true, "value": big_reply }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "turns=1,parts=1\n");
    let final_log: HostCallLog = serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    assert_eq!(final_log.records.len(), 1);
    assert_eq!(final_log.records[0].capability, "transcript");
    assert_eq!(final_log.records[0].method, "read");
}

#[test]
fn d12_rng_state_validation_finished_snapshot_and_id_echo() {
    let tmp = TempDir::new().unwrap();
    let target_dir = tmp.path().join("target");
    std::fs::create_dir_all(&target_dir).unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    // 1. `id` echo on `start`, `snapshot`, `restore`, `overlay_commit` (success & error).
    let pause_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.transcript.read().await?;
    Ok(())
}
"#;
    let hc = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "id": "req-start-1",
            "session_id": "d12-s1",
            "source": pause_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    assert_eq!(hc.header["id"], "req-start-1");

    let dup_start = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "id": "req-dup-1",
            "session_id": "d12-s1",
            "source": pause_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(dup_start.header["kind"], "session_exists");
    assert_eq!(dup_start.header["id"], "req-dup-1");

    let snap = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "id": "req-snap-1",
            "session_id": "d12-s1"
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap.op(), Some("snapshot"));
    assert_eq!(snap.header["id"], "req-snap-1");

    let snap_missing = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "id": "req-snap-miss",
            "session_id": "no-such"
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap_missing.header["kind"], "session_not_found");
    assert_eq!(snap_missing.header["id"], "req-snap-miss");

    // 2. Malformed `rng_state` rejected as `invalid_request` (with `id` echoed).
    for bad_rng in [json!("not-a-u64"), json!(-5), json!("+42"), json!(true)] {
        let bad_rest = srv
            .handle_frame(&RawFrame::new(
                json!({
                    "op": "restore",
                    "id": "req-bad-rng",
                    "session_id": "d12-bad-rng",
                    "source": pause_src,
                    "grant": {},
                    "limits": {},
                    "rng_state": bad_rng
                }),
                snap.payload.clone(),
            ))
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(bad_rest.op(), Some("error"));
        assert_eq!(bad_rest.header["kind"], "invalid_request");
        assert_eq!(bad_rest.header["id"], "req-bad-rng");
    }

    // Valid restore echoes `id`.
    let ok_rest = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "id": "req-rest-1",
                "session_id": "d12-s2",
                "source": pause_src,
                "grant": {},
                "limits": {},
                "rng_state": snap.header["rng_state"]
            }),
            snap.payload,
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(ok_rest.op(), Some("host_call"));
    assert_eq!(ok_rest.header["id"], "req-rest-1");

    // 3. `overlay_commit` echoes `id` on both success and error.
    let base_hash = tine_host::overlay::compute_tree_hash(&target_dir).unwrap();
    let ok_commit = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "overlay_commit",
            "id": "req-oc-ok",
            "manifest": {
                "version": tine_host::overlay::OVERLAY_MANIFEST_VERSION,
                "base_tree_hash": base_hash,
                "total_bytes": 0,
                "entries": {}
            },
            "target_dir": target_dir
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(ok_commit.op(), Some("overlay_committed"));
    assert_eq!(ok_commit.header["id"], "req-oc-ok");

    let bad_commit = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "overlay_commit",
            "id": "req-oc-bad",
            "manifest": {
                "version": 999,
                "base_tree_hash": base_hash,
                "total_bytes": 0,
                "entries": {}
            },
            "target_dir": target_dir
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(bad_commit.op(), Some("error"));
    assert_eq!(bad_commit.header["kind"], "overlay_commit_error");
    assert_eq!(bad_commit.header["id"], "req-oc-bad");

    // 4. Finished (`Finished`) VM snapshot rejected cleanly on `restore`!
    let fin_src = "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }\n";
    let checked = check_source(fin_src, CheckOptions::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let mut fin_vm = Vm::new_with_profile(bc, CapProfile::WOT, false, VmLimits::default()).unwrap();
    assert!(matches!(fin_vm.run(), VmOutcome::Finished(_)));
    let fin_snap = tine_snap::snapshot_vm(&fin_vm).unwrap();
    let bad_fin_restore = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "id": "req-fin-snap",
                "session_id": "d12-fin",
                "source": fin_src,
                "grant": {},
                "limits": { "max_fuel": 500_000_000u64 }
            }),
            fin_snap,
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(bad_fin_restore.op(), Some("error"));
    assert_eq!(bad_fin_restore.header["kind"], "snapshot_mismatch");
    assert_eq!(bad_fin_restore.header["id"], "req-fin-snap");
}

#[test]
fn vm_instance_id_and_slot_evicted_across_handle_frame_and_serve() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_cfg(&tmp));

    // 1. `done` emits `vm_instance_id` and `slot_evicted: true`, and retrying same `session_id` mints a fresh ID.
    let ok_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("ok");
    Ok(())
}
"#;
    let done1 = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-done",
            "source": ok_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done1.op(), Some("done"));
    let vm1 = done1.header["vm_instance_id"]
        .as_str()
        .expect("done must emit vm_instance_id")
        .to_string();
    assert!(!vm1.is_empty());
    assert_eq!(done1.header["slot_evicted"].as_bool(), Some(true));
    assert!(!srv.has_session("meta-done"));

    let done2 = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-done",
            "source": ok_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done2.op(), Some("done"));
    let vm2 = done2.header["vm_instance_id"].as_str().unwrap();
    assert_ne!(vm1, vm2, "retrying same session_id must mint fresh vm_instance_id");
    assert_eq!(done2.header["slot_evicted"].as_bool(), Some(true));

    // 2. `call_id_mismatch` retains slot (`slot_evicted: false`), then `bad_reply` evicts (`slot_evicted: true`),
    //    and retrying same `session_id` after `bad_reply` mints a new `vm_instance_id`.
    let ask_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.judge.ask(JsonValue::String("q".to_string()), vec![JudgeQuestion::noul("q1", "ok?")], None).await?;
    Ok(())
}
"#;
    let hc = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-resume",
            "source": ask_src,
            "grant": { "allow_judge": true },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc.op(), Some("host_call"));
    assert!(hc.header.get("vm_instance_id").is_none());
    assert!(hc.header.get("slot_evicted").is_none());
    assert!(srv.has_session("meta-resume"));

    let mismatch = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "meta-resume",
            "call_id": "wrong-call-id",
            "reply": { "ok": true, "value": {} }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(mismatch.op(), Some("error"));
    assert_eq!(mismatch.header["kind"], "call_id_mismatch");
    assert_eq!(mismatch.header["slot_evicted"].as_bool(), Some(false));
    let vm_resume_1 = mismatch.header["vm_instance_id"].as_str().unwrap().to_string();
    assert!(srv.has_session("meta-resume"));

    let bad = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "meta-resume",
            "call_id": hc.header["call_id"],
            "reply": { "ok": true, "value": "malformed" }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(bad.op(), Some("error"));
    assert_eq!(bad.header["kind"], "bad_reply");
    assert_eq!(bad.header["slot_evicted"].as_bool(), Some(true));
    assert_eq!(bad.header["vm_instance_id"].as_str(), Some(vm_resume_1.as_str()));
    assert!(!srv.has_session("meta-resume"));

    // Retry same session_id after eviction -> fresh `vm_instance_id` on `bad_reply` / `done`
    let hc_retry = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-resume",
            "source": ask_src,
            "grant": { "allow_judge": true },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(hc_retry.op(), Some("host_call"));
    let bad_retry = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "meta-resume",
            "reply": { "ok": true, "value": 123 }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(bad_retry.header["kind"], "bad_reply");
    assert_eq!(bad_retry.header["slot_evicted"].as_bool(), Some(true));
    assert_ne!(
        bad_retry.header["vm_instance_id"].as_str(),
        Some(vm_resume_1.as_str())
    );

    // 3. Recoverable `fuel_exhausted` limit retains slot (`slot_evicted: false`), follow-up resume gets
    //    `limit_exhausted` (`slot_evicted: false`, same `vm_instance_id`), and `restore` mints a new ID.
    let spin_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut sum: i64 = 0;
    for i in 0..100 {
        sum += i;
    }
    println!("sum={sum}");
    Ok(())
}
"#;
    let lim = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-fuel",
            "source": spin_src,
            "grant": {},
            "limits": { "max_fuel": 50 }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(lim.op(), Some("limit"));
    assert_eq!(lim.header["kind"], "fuel_exhausted");
    assert_eq!(lim.header["recoverable"].as_bool(), Some(true));
    assert_eq!(lim.header["slot_evicted"].as_bool(), Some(false));
    let vm_fuel = lim.header["vm_instance_id"].as_str().unwrap().to_string();
    assert!(srv.has_session("meta-fuel"));

    let lim_resume = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "meta-fuel",
            "reply": { "ok": true, "value": null }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(lim_resume.op(), Some("error"));
    assert_eq!(lim_resume.header["kind"], "limit_exhausted");
    assert_eq!(lim_resume.header["slot_evicted"].as_bool(), Some(false));
    assert_eq!(lim_resume.header["vm_instance_id"].as_str(), Some(vm_fuel.as_str()));
    assert!(srv.has_session("meta-fuel"));

    let snap = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "session_id": "meta-fuel"
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap.op(), Some("snapshot"));

    let restored_done = srv
        .handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": "meta-fuel-restored",
                "source": spin_src,
                "grant": {},
                "limits": { "max_fuel": 500_000 }
            }),
            snap.payload,
        ))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(restored_done.op(), Some("done"));
    assert_eq!(restored_done.header["slot_evicted"].as_bool(), Some(true));
    assert_ne!(
        restored_done.header["vm_instance_id"].as_str(),
        Some(vm_fuel.as_str())
    );

    // 4. Non-recoverable limit (`depth_exceeded`) and `panic` both emit `slot_evicted: true` and evict.
    let depth_src = r#"
use tine_std::prelude::*;
fn recurse(n: i64) -> i64 {
    if n <= 0 { 0 } else { 1 + recurse(n - 1) }
}
pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", recurse(50));
    Ok(())
}
"#;
    let depth_lim = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-depth",
            "source": depth_src,
            "grant": {},
            "limits": { "max_recursion_depth": 4 }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(depth_lim.op(), Some("limit"));
    assert_eq!(depth_lim.header["kind"], "recursion_depth");
    assert_eq!(depth_lim.header["recoverable"].as_bool(), Some(false));
    assert_eq!(depth_lim.header["slot_evicted"].as_bool(), Some(true));
    assert!(depth_lim.header["vm_instance_id"].as_str().is_some());
    assert!(!srv.has_session("meta-depth"));

    let panic_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    panic!("boom");
}
"#;
    let panic_err = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "meta-panic",
            "source": panic_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(panic_err.op(), Some("error"));
    assert_eq!(panic_err.header["kind"], "panic");
    assert_eq!(panic_err.header["slot_evicted"].as_bool(), Some(true));
    assert!(panic_err.header["vm_instance_id"].as_str().is_some());
    assert!(!srv.has_session("meta-panic"));

    // 5. Concurrent `serve()` path emits matching `vm_instance_id` & `slot_evicted` metadata and allows retry.
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_cfg(&tmp);
    let server_handle = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });
    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "serve-meta",
                "source": ask_src,
                "grant": { "allow_judge": true },
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let f1 = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(f1.op(), Some("host_call"));

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "serve-meta",
                "reply": { "ok": true, "value": "not-an-object" }
            }),
            &[],
        )
        .unwrap();
    let f_bad = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(f_bad.op(), Some("error"));
    assert_eq!(f_bad.header["kind"], "bad_reply");
    assert_eq!(f_bad.header["slot_evicted"].as_bool(), Some(true));
    let serve_vm1 = f_bad.header["vm_instance_id"].as_str().unwrap().to_string();

    // Immediate retry with same `session_id` succeeds because slot was evicted.
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "serve-meta",
                "source": ok_src,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let f_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(f_done.op(), Some("done"));
    assert_eq!(f_done.header["slot_evicted"].as_bool(), Some(true));
    assert_ne!(f_done.header["vm_instance_id"].as_str(), Some(serve_vm1.as_str()));

    drop(c_w);
    drop(c_r);
    server_handle.join().unwrap().unwrap();
}

#[test]
fn start_req_replay_log_replays_local_and_external_calls_deterministically() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::write(repo_dir.join("input.txt"), "hello-repo").unwrap();

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let ts = cx.clock.now().await?;
    let r = cx.rand.u64().await?;
    let content = cx.repo.read_to_string("input.txt").await?;
    cx.work.write("out.txt", "recorded-work").await?;
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let blob = tree.read("data.bin").await?;
    let ans = cx.judge.ask(
        JsonValue::String("q".to_string()),
        vec![JudgeQuestion::noul("q1", "ok?")],
        None,
    ).await?;
    println!("ts={ts};r={r};repo={content};blob_len={};b0={};judge={}", blob.len(), blob[0], ans.all_yes());
    Ok(())
}
"#;

    let mut srv = HostServer::new(make_cfg(&tmp));
    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "rec-live",
            "source": src,
            "clock_seed": 1_700_000_000_000u64,
            "rand_seed": 4242,
            "record_replay_log": true,
            "grant": {
                "profile": "all",
                "repo_dir": repo_dir,
                "work_dir": work_dir,
                "allow_clock": true,
                "allow_rand": true,
                "allow_vc": true,
                "allow_judge": true
            },
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();

    let bin_bytes = vec![7u8, 8, 9, 250];
    let done = loop {
        match cur.op() {
            Some("host_call") => {
                let sid = cur.header["session_id"].as_str().unwrap().to_string();
                let cap = cur.header["capability"].as_str().unwrap();
                let method = cur.header["method"].as_str().unwrap();
                let (reply_hdr, payload) = match (cap, method) {
                    ("vc", "repo") => (json!({ "ok": true, "value": { "writable": false } }), Vec::new()),
                    ("vc", "at") => (
                        json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
                        Vec::new(),
                    ),
                    ("vc", "read") => (
                        json!({ "ok": true, "value": { "bytes_in_payload": true } }),
                        bin_bytes.clone(),
                    ),
                    ("judge", "ask") => (
                        json!({
                            "ok": true,
                            "value": {
                                "answers": {
                                    "q1": { "id": "q1", "type": "noul", "answer": "yes", "prob": 0.95, "calibrated": true }
                                },
                                "calibrated": true,
                                "backend": "sim",
                                "cached": false,
                                "latency_ms": 1
                            }
                        }),
                        Vec::new(),
                    ),
                    other => panic!("unexpected external host_call {other:?}"),
                };
                cur = srv
                    .handle_frame(&RawFrame::new(
                        json!({ "op": "resume", "session_id": sid, "reply": reply_hdr }),
                        payload,
                    ))
                    .into_iter()
                    .next()
                    .unwrap();
            }
            Some("done") => break cur,
            other => panic!("unexpected frame {other:?}: {cur:?}"),
        }
    };
    let expected_stdout = done.header["stdout"].as_str().unwrap().to_string();
    let captured_log_val = done.header["replay_log"].clone();
    let captured_log: HostCallLog = serde_json::from_value(captured_log_val.clone()).unwrap();
    // Verify `vc.read` recorded compact `bytes_b64` inside `captured_log`.
    let vc_read_rec = captured_log
        .records
        .iter()
        .find(|r| r.capability == "vc" && r.method == "read")
        .unwrap();
    assert!(vc_read_rec.result.as_ref().unwrap()["bytes"].is_null());
    assert!(vc_read_rec.result.as_ref().unwrap()["bytes_b64"].is_string());

    // 1. Replay via `op: "start"` with DIFFERENT seeds & NO repo_dir/work_dir -> zero `host_call`s, identical `stdout`!
    let replay_done = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "replay-json",
            "source": src,
            "clock_seed": 999,
            "rand_seed": 777,
            "grant": { "profile": "all" },
            "limits": {},
            "replay_log": captured_log_val
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(replay_done.op(), Some("done"), "got {replay_done:?}");
    assert_eq!(replay_done.header["stdout"].as_str(), Some(expected_stdout.as_str()));
    assert_eq!(replay_done.header["slot_evicted"].as_bool(), Some(true));
    assert!(replay_done.header["vm_instance_id"].as_str().is_some());

    // 2. Replay via headered JSONL string over concurrent `serve()` stream + mismatched header hash error.
    let bc_hash = tine_bc::compile_program(
        &check_source(
            src,
            CheckOptions {
                profile: tine_host::server::CapProfile::ALL,
                ..CheckOptions::default()
            },
        )
        .program,
    )
    .unwrap()
    .blake3_hash();
    let hdr = tine_snap::ReplayLogHeader::new(
        env!("CARGO_PKG_VERSION"),
        "blake3:0000000000000000000000000000000000000000000000000000000000000000",
        &bc_hash,
        "all",
        false,
    );
    let jsonl_str = tine_snap::write_replay_jsonl_with_header(&hdr, &captured_log).unwrap();

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg_serve = make_cfg(&tmp);
    let server_handle = thread::spawn(move || {
        let mut s = HostServer::new(cfg_serve);
        s.serve(&mut s_r, &mut s_w)
    });
    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "serve-replay-jsonl",
                "source": src,
                "clock_seed": 111,
                "rand_seed": 222,
                "grant": { "profile": "all" },
                "limits": {},
                "replay_log": jsonl_str
            }),
            &[],
        )
        .unwrap();
    let serve_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(serve_done.op(), Some("done"), "got {serve_done:?}");
    assert_eq!(serve_done.header["stdout"].as_str(), Some(expected_stdout.as_str()));

    let bad_hdr = tine_snap::ReplayLogHeader::new(
        env!("CARGO_PKG_VERSION"),
        "blake3:0000000000000000000000000000000000000000000000000000000000000000",
        "blake3:1111111111111111111111111111111111111111111111111111111111111111",
        "all",
        false,
    );
    let bad_jsonl = tine_snap::write_replay_jsonl_with_header(&bad_hdr, &captured_log).unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "serve-bad-hdr",
                "source": src,
                "grant": { "profile": "all" },
                "limits": {},
                "replay_log": bad_jsonl
            }),
            &[],
        )
        .unwrap();
    let bad_hdr_resp = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(bad_hdr_resp.op(), Some("error"));
    assert_eq!(bad_hdr_resp.header["kind"], "replay_error");

    drop(c_w);
    drop(c_r);
    server_handle.join().unwrap().unwrap();

    // 3. `vc_replay_by_object_id` compact `{ object_id }` log hydrates from `ctx.blob_store` on `start`.
    let mut cfg_oid = make_cfg(&tmp);
    cfg_oid.vc_replay_by_object_id = true;
    let mut srv_oid = HostServer::new(cfg_oid);
    let oid_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let b = tree.read("bin").await?;
    println!("len={};sum={}", b.len(), b.iter().map(|x| *x as u64).sum::<u64>());
    Ok(())
}
"#;
    let oid_bytes = vec![10u8, 20, 30, 40];
    let oid_hash = format!("blake3:{}", blake3::hash(&oid_bytes).to_hex());
    let mut c = srv_oid
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "oid-rec",
            "source": oid_src,
            "grant": {},
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();
    let oid_done = loop {
        match c.op() {
            Some("host_call") => {
                let sid = c.header["session_id"].as_str().unwrap().to_string();
                let (h, p) = match c.header["method"].as_str().unwrap() {
                    "repo" => (json!({ "ok": true, "value": { "writable": false } }), Vec::new()),
                    "at" => (
                        json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
                        Vec::new(),
                    ),
                    "read" => (
                        json!({ "ok": true, "value": { "bytes_in_payload": true, "object_id": oid_hash } }),
                        oid_bytes.clone(),
                    ),
                    other => panic!("unexpected {other}"),
                };
                c = srv_oid
                    .handle_frame(&RawFrame::new(
                        json!({ "op": "resume", "session_id": sid, "reply": h }),
                        p,
                    ))
                    .into_iter()
                    .next()
                    .unwrap();
            }
            Some("done") => break c,
            other => panic!("unexpected {other:?}: {c:?}"),
        }
    };
    let oid_replay = srv_oid
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "oid-replay",
            "source": oid_src,
            "grant": {},
            "limits": {},
            "replay_log": oid_done.header["replay_log"]
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(oid_replay.op(), Some("done"), "got {oid_replay:?}");
    assert_eq!(oid_replay.header["stdout"], "len=4;sum=100\n");

    // 4. Error paths: mismatch, exhausted (too few records), unexhausted (extra record), invalid payload.
    let small_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    println!("t={t}");
    Ok(())
}
"#;
    let mismatch = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "err-mismatch",
            "source": small_src,
            "grant": { "profile": "pure", "allow_clock": true },
            "limits": {},
            "replay_log": { "records": [{ "capability": "rand", "method": "u64", "args": null, "result": { "Ok": 1 } }] }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(mismatch.op(), Some("error"));
    assert_eq!(mismatch.header["kind"], "replay_error");
    assert_eq!(mismatch.header["slot_evicted"].as_bool(), Some(true));
    assert!(mismatch.header["vm_instance_id"].as_str().is_some());
    assert!(!srv.has_session("err-mismatch"));

    let exhausted = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "err-exhausted",
            "source": small_src,
            "grant": { "profile": "pure", "allow_clock": true },
            "limits": {},
            "replay_log": { "records": [] }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(exhausted.op(), Some("error"));
    assert_eq!(exhausted.header["kind"], "replay_error");
    assert_eq!(exhausted.header["slot_evicted"].as_bool(), Some(true));
    assert!(exhausted.header["vm_instance_id"].as_str().is_some());

    let unexhausted = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "err-extra",
            "source": small_src,
            "grant": { "profile": "pure", "allow_clock": true },
            "limits": {},
            "replay_log": {
                "records": [
                    { "capability": "clock", "method": "now", "args": null, "result": { "Ok": 123 } },
                    { "capability": "clock", "method": "now", "args": null, "result": { "Ok": 456 } }
                ]
            }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(unexhausted.op(), Some("error"));
    assert_eq!(unexhausted.header["kind"], "replay_error");
    assert_eq!(unexhausted.header["slot_evicted"].as_bool(), Some(true));
    assert!(unexhausted.header["vm_instance_id"].as_str().is_some());

    let invalid_rl = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "err-invalid",
            "source": small_src,
            "grant": {},
            "limits": {},
            "replay_log": 42
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(invalid_rl.op(), Some("error"));
    assert_eq!(invalid_rl.header["kind"], "invalid_request");
}

