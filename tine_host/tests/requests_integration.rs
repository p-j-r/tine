#![forbid(unsafe_code)]

use std::io::{Cursor, Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;
use tine_bc::BcModule;
use tine_check::{CheckOptions, check_source};
use tine_host::fastpath::{FastPathConfig, FastPathManager};
use tine_host::frame::{FrameCodec, FrameLimits, RawFrame, WireEncoding};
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

fn make_cfg(tmp: &TempDir) -> HostServerConfig {
    HostServerConfig {
        fastpath: FastPathConfig {
            enabled: false,
            cache_dir: tmp.path().join("fp"),
            ..FastPathConfig::default()
        },
        ..HostServerConfig::default()
    }
}

/// Validates raw ETF term bytes emitted by the server:
/// - starts with ETF version `131`
/// - uses ONLY builtin atoms (`nil`, `true`, `false`)
/// - encodes all map keys as `BINARY_EXT` (`109`), never allocating new BEAM atoms.
fn assert_etf_safe_atoms_and_keys(bytes: &[u8]) {
    assert_eq!(bytes.first().copied(), Some(131), "missing ETF version 131");
    let mut pos = 1usize;

    fn read_u8(b: &[u8], pos: &mut usize) -> u8 {
        let v = b[*pos];
        *pos += 1;
        v
    }
    fn read_u16(b: &[u8], pos: &mut usize) -> usize {
        let v = u16::from_be_bytes([b[*pos], b[*pos + 1]]) as usize;
        *pos += 2;
        v
    }
    fn read_u32(b: &[u8], pos: &mut usize) -> usize {
        let v = u32::from_be_bytes([b[*pos], b[*pos + 1], b[*pos + 2], b[*pos + 3]]) as usize;
        *pos += 4;
        v
    }

    fn walk(b: &[u8], pos: &mut usize, is_map_key: bool) {
        let tag = read_u8(b, pos);
        if is_map_key {
            assert_eq!(tag, 109, "map key must be BINARY_EXT (109), got tag {tag}");
        }
        match tag {
            70 => *pos += 8,  // NEW_FLOAT_EXT
            97 => *pos += 1,  // SMALL_INTEGER_EXT
            98 => *pos += 4,  // INTEGER_EXT
            106 => {}         // NIL_EXT
            109 => {
                let len = read_u32(b, pos);
                *pos += len;
            }
            110 => {
                let n = read_u8(b, pos) as usize;
                *pos += 1 + n;
            }
            111 => {
                let n = read_u32(b, pos);
                *pos += 1 + n;
            }
            100 | 118 => {
                let len = read_u16(b, pos);
                let atom = std::str::from_utf8(&b[*pos..*pos + len]).unwrap();
                assert!(
                    matches!(atom, "nil" | "true" | "false"),
                    "forbidden dynamic ETF atom `{atom}`"
                );
                *pos += len;
            }
            115 | 119 => {
                let len = read_u8(b, pos) as usize;
                let atom = std::str::from_utf8(&b[*pos..*pos + len]).unwrap();
                assert!(
                    matches!(atom, "nil" | "true" | "false"),
                    "forbidden dynamic ETF atom `{atom}`"
                );
                *pos += len;
            }
            108 => {
                let len = read_u32(b, pos);
                for _ in 0..len {
                    walk(b, pos, false);
                }
                walk(b, pos, false); // NIL_EXT tail
            }
            116 => {
                let arity = read_u32(b, pos);
                for _ in 0..arity {
                    walk(b, pos, true);
                    walk(b, pos, false);
                }
            }
            other => panic!("unexpected ETF tag {other}"),
        }
    }

    walk(bytes, &mut pos, false);
    assert_eq!(pos, bytes.len(), "trailing bytes after ETF term");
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
    replay_vm.set_binary_vc_payload(true);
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
fn etf_wire_encoding_roundtrip_and_atom_safety() {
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
        description: "etf roundtrip".to_string(),
    }).await?;
    let chk = tree.check(&rev.change_id, true).await?;
    println!("etf={}|{}", rev.rev_id, chk.passed);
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
        .client_handshake_with_encoding(&mut c_r, &mut c_w, WireEncoding::Etf)
        .unwrap();
    assert_eq!(welcome["encoding"], "etf");
    assert_eq!(codec.encoding, WireEncoding::Etf);

    // Helper reading one raw frame from `c_r`, asserting ETF atom safety on header bytes,
    // and decoding with `codec`.
    let read_verified_etf = |r: &mut ChannelReader, c: &FrameCodec| -> RawFrame {
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf).unwrap();
        let frame_len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; frame_len];
        r.read_exact(&mut body).unwrap();
        let header_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
        assert_etf_safe_atoms_and_keys(&body[4..4 + header_len]);
        c.decode_frame_body(&body, FrameLimits::default().max_frame_bytes)
            .unwrap()
    };

    // 1. Check over ETF
    codec
        .write_frame(
            &mut c_w,
            &json!({ "op": "check", "id": "etf-chk", "source": src }),
            &[],
        )
        .unwrap();
    let checked = read_verified_etf(&mut c_r, &codec);
    assert_eq!(checked.op(), Some("checked"));
    assert_eq!(checked.header["id"], "etf-chk");
    assert_eq!(checked.header["ok"], true);
    let bc_hash = checked.header["bytecode_hash"].as_str().unwrap().to_string();

    // 2. Start by bytecode_hash over ETF
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "etf-s1",
                "bytecode_hash": bc_hash,
                "grant": { "vc": { "repos": ["app"], "ro": ["."], "rw": ["src"] } },
                "limits": {}
            }),
            &[],
        )
        .unwrap();

    // Drive past binary `vc.read` and binary `vc.commit`, pause at `vc.check`,
    // then snapshot -> stop -> restore -> resume -> done!
    let mut commit_payload = Vec::new();
    loop {
        let hc = read_verified_etf(&mut c_r, &codec);
        assert_eq!(hc.op(), Some("host_call"));
        let method = hc.header["method"].as_str().unwrap();
        if method == "check" {
            break;
        }
        let (reply, payload): (JsonValue, &[u8]) = match method {
            "repo" => (json!({ "ok": true, "value": { "writable": true } }), &[]),
            "at" => (
                json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
                &[],
            ),
            "read" => (
                json!({ "ok": true, "value": { "bytes_in_payload": true } }),
                b"etf-bytes",
            ),
            "commit" => {
                assert_eq!(hc.header["args"]["edits"][0]["content_offset"], 0);
                assert_eq!(hc.header["args"]["edits"][0]["content_len"], 9);
                commit_payload = hc.payload;
                (
                    json!({ "ok": true, "value": { "change_id": "c1", "rev_id": "rev:etf" } }),
                    &[],
                )
            }
            other => panic!("unexpected method {other}"),
        };
        codec
            .write_frame(
                &mut c_w,
                &json!({ "op": "resume", "session_id": "etf-s1", "reply": reply }),
                payload,
            )
            .unwrap();
    }
    assert_eq!(commit_payload, b"etf-bytes");

    codec
        .write_frame(&mut c_w, &json!({ "op": "snapshot", "session_id": "etf-s1" }), &[])
        .unwrap();
    let snap = read_verified_etf(&mut c_r, &codec);
    assert_eq!(snap.op(), Some("snapshot"));

    codec
        .write_frame(&mut c_w, &json!({ "op": "stop", "session_id": "etf-s1" }), &[])
        .unwrap();

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "etf-s2",
                "bytecode_hash": bc_hash,
                "grant": { "vc": { "repos": ["app"], "ro": ["."], "rw": ["src"] } },
                "limits": {},
                "clock_ms": snap.header["clock_ms"],
                "rng_state": snap.header["rng_state"]
            }),
            &snap.payload,
        )
        .unwrap();
    let restored_hc = read_verified_etf(&mut c_r, &codec);
    assert_eq!(restored_hc.op(), Some("host_call"));
    assert_eq!(restored_hc.header["method"], "check");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "etf-s2",
                "reply": { "ok": true, "value": { "passed": true, "action_result_ids": [] } }
            }),
            &[],
        )
        .unwrap();
    let done = read_verified_etf(&mut c_r, &codec);
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "etf=rev:etf|true\n");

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
                &json!({ "edits": [{ "path": ".git/config" }] })
            )
            .is_err()
    );
    assert!(
        git_grant
            .authorize(
                "commit",
                &json!({ "edits": [{ "path": ".wot/notes" }] })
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
                &json!({ "edits": [{ "path": ".wot/config" }] })
            )
            .is_err()
    );
    assert!(
        default_grant
            .authorize(
                "commit",
                &json!({ "edits": [{ "path": ".git/config" }] })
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
    let fp_mgr = FastPathManager::new(cfg.fastpath.clone());
    let mut srv = HostServer::with_modules_and_fastpath(cfg, reg.clone(), fp_mgr);

    let lib_prog = r#"
use tine_std::prelude::*;
use lib::util::scale;
pub async fn run(cx: Cx) -> Result<()> {
    let ans = cx.judge.ask("s", vec!["ok?".to_string()]).await?;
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
        "reply": { "ok": true, "value": { "verdicts": [{ "question": "ok?", "answer": true, "reason": "y" }] } }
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
    assert_eq!(lean_srv.session_has_source_bundle("lean-000"), Some(false));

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
    let rep = cx.judge.ask("q", vec!["ok?".to_string()]).await?;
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
                    "value": { "verdicts": [{ "question": "ok?", "answer": true, "reason": "ok" }] }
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
    assert_eq!(lim.header["kind"], "time");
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
fn etf_handshake_client_roundtrip_via_cursor() {
    // Also verify `FrameCodec::encode_typed_frame` / `Cursor` roundtrip with ETF encoding.
    let mut codec = FrameCodec {
        limits: FrameLimits::default(),
        encoding: WireEncoding::Etf,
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

