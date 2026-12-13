use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use serde_json::json;
use tempfile::TempDir;
use tine_bc::FnIdx;
use tine_host::fastpath::{
    CompiledArtifact, CompiledHelperRunner, CompiledHelperSpec, FastPathConfig, FastPathManager,
    RustcFastPathRunner, ShadowOutcome, ShadowResultRecord, ShadowVerifier, SourceBundle,
    compute_cache_key, detect_candidates, extract_fn_and_callee_sources,
};
use tine_host::frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec, FrameError, FrameLimits,
    PROTOCOL_NAME, PROTOCOL_VERSION, RawFrame, check_json_depth,
};
use tine_host::local_caps::{LocalCaps, LocalCapsConfig};
use tine_host::modules::{ModuleRegistry, compute_module_hash};
use tine_host::server::{HostServer, HostServerConfig};
use tine_std::host::{HostRequest, ReplayHost};
use tine_std::json::Value as TineJsonValue;
use tine_vm::{FastPathError, FnExecMode, FnFuelStats, Vm, VmLimits, VmOutcome};

// ── In-memory bidirectional pipe for streaming `HostServer::serve` tests ─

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

fn make_fastpath_disabled_config(cache_dir: PathBuf) -> HostServerConfig {
    HostServerConfig {
        frame_limits: FrameLimits::default(),
        fastpath: FastPathConfig {
            enabled: false,
            cache_dir,
            ..FastPathConfig::default()
        },
        blob_store_dir: None,
        auto_promote_fastpath: false,
        wait_fastpath_on_done: false,
        vc_replay_by_object_id: false,
        ..HostServerConfig::default()
    }
}

// ── 1. §2.2 Wire Framing Tests ───────────────────────────────────────────

#[test]
fn frame_roundtrip_and_binary_payload() {
    let codec = FrameCodec::default();
    let header = json!({"op": "snapshot", "session_id": "s1", "version": 2});
    let payload: Vec<u8> = vec![0x00, 0xff, 0x80, 0x54, 0x49, 0x4e, 0x45, 0x01];

    let wire = codec.encode_frame(&header, &payload).unwrap();
    let frame_len = u32::from_be_bytes([wire[0], wire[1], wire[2], wire[3]]) as usize;
    let json_len = u32::from_be_bytes([wire[4], wire[5], wire[6], wire[7]]) as usize;
    assert_eq!(frame_len, 4 + json_len + payload.len());
    assert_eq!(wire.len(), 4 + frame_len);

    let mut cur = Cursor::new(wire);
    let decoded = codec.read_frame(&mut cur).unwrap();
    assert_eq!(decoded.header, header);
    assert_eq!(decoded.payload, payload);
}

#[test]
fn frame_rejects_oversized_before_allocation_and_chunks() {
    let codec = FrameCodec::default();
    // Claim FrameLen = u32::MAX; must reject BEFORE allocating 4 GiB.
    let mut evil = Vec::new();
    evil.extend_from_slice(&u32::MAX.to_be_bytes());
    evil.extend_from_slice(&2u32.to_be_bytes());
    let err = codec.read_frame(&mut Cursor::new(evil)).unwrap_err();
    assert!(matches!(err, FrameError::FrameTooLarge { .. }));

    // FrameLen < 4 rejected.
    let err_small = codec
        .read_frame(&mut Cursor::new(3u32.to_be_bytes().to_vec()))
        .unwrap_err();
    assert!(matches!(err_small, FrameError::InvalidFrame(_)));

    // Chunk limit (1 MiB) enforced on read_chunk_frame and `stream: true`.
    let big_payload = vec![b'a'; DEFAULT_MAX_CHUNK_BYTES + 16];
    let header = json!({"op": "chunk", "stream": true});
    let wire = codec.encode_frame(&header, &big_payload).unwrap();
    let chunk_err = codec.read_chunk_frame(&mut Cursor::new(&wire)).unwrap_err();
    assert!(matches!(chunk_err, FrameError::FrameTooLarge { .. }));
    let stream_err = codec.read_frame(&mut Cursor::new(&wire)).unwrap_err();
    assert!(matches!(stream_err, FrameError::ChunkTooLarge { .. }));
}

#[test]
fn frame_rejects_10000_deep_json_bomb_before_serde_json() {
    let mut bomb = String::with_capacity(20_000);
    for _ in 0..10_000 {
        bomb.push('[');
    }
    for _ in 0..10_000 {
        bomb.push(']');
    }
    let err = check_json_depth(bomb.as_bytes(), DEFAULT_MAX_JSON_DEPTH).unwrap_err();
    assert!(matches!(
        err,
        FrameError::JsonNestingExceeded {
            max: DEFAULT_MAX_JSON_DEPTH,
            ..
        }
    ));

    // Also verify wire decoding rejects it before serde_json runs.
    let mut wire = Vec::new();
    let json_bytes = bomb.as_bytes();
    let frame_len = (4 + json_bytes.len()) as u32;
    wire.extend_from_slice(&frame_len.to_be_bytes());
    wire.extend_from_slice(&(json_bytes.len() as u32).to_be_bytes());
    wire.extend_from_slice(json_bytes);
    let codec = FrameCodec::default();
    let decode_err = codec.read_frame(&mut Cursor::new(wire)).unwrap_err();
    assert!(matches!(decode_err, FrameError::JsonNestingExceeded { .. }));
}

#[test]
fn frame_allows_deep_braces_inside_json_strings() {
    let nested_code = format!(
        "fn f() {{ {} {} }}",
        "{".repeat(200),
        "}".repeat(200)
    );
    let header = json!({
        "op": "check",
        "source": format!("{nested_code} \"escaped\\\"quote\\\\\"")
    });
    let codec = FrameCodec::default();
    let wire = codec.encode_frame(&header, &[]).unwrap();
    let decoded = codec.read_frame(&mut Cursor::new(wire)).unwrap();
    assert_eq!(decoded.header, header);
}

#[test]
fn handshake_welcome_and_rejection() {
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cache = TempDir::new().unwrap();
    let cfg = make_fastpath_disabled_config(cache.path().to_path_buf());
    let t = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    let welcome = codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    assert_eq!(welcome["op"], "welcome");
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION);
    assert_eq!(welcome["protocol"], PROTOCOL_NAME);
    drop(c_w);
    drop(c_r);
    t.join().unwrap().unwrap();

    // Bad version closes handshake with error.
    let ((c_r2, mut c_w2), (mut s_r2, mut s_w2)) = duplex_pipes();
    let cache2 = TempDir::new().unwrap();
    let cfg2 = make_fastpath_disabled_config(cache2.path().to_path_buf());
    let t2 = thread::spawn(move || {
        let mut srv = HostServer::new(cfg2);
        srv.serve(&mut s_r2, &mut s_w2)
    });
    codec
        .write_frame(&mut c_w2, &json!({"op": "hello", "vsn": 99}), &[])
        .unwrap();
    drop(c_w2);
    drop(c_r2);
    let srv_res = t2.join().unwrap();
    assert!(matches!(srv_res, Err(FrameError::HandshakeFailed(_))));
}

// ── 2. Local Capability Sandbox & Symlink Confinement Tests ──────────────

#[cfg(unix)]
#[test]
fn local_caps_strict_confinement_and_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    let outside_dir = tmp.path().join("outside");
    std::fs::create_dir_all(repo_dir.join("sub")).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&outside_dir).unwrap();

    std::fs::write(repo_dir.join("hello.txt"), "world").unwrap();
    std::fs::write(repo_dir.join("sub/a.rs"), "fn a() {}").unwrap();
    std::fs::write(outside_dir.join("secret.txt"), "TOP_SECRET").unwrap();

    // Symlink inside work pointing outside (both live dir and dangling target).
    symlink(&outside_dir, work_dir.join("escape_dir")).unwrap();
    symlink(
        outside_dir.join("does_not_exist_yet.txt"),
        work_dir.join("dangling_link"),
    )
    .unwrap();
    // Same-name prefix dir trap (`work_evil` next to `work`).
    let prefix_trap = tmp.path().join("work_evil");
    std::fs::create_dir_all(&prefix_trap).unwrap();
    std::fs::write(prefix_trap.join("trap.txt"), "trap").unwrap();
    symlink(&prefix_trap, work_dir.join("trap_link")).unwrap();

    let mut caps = LocalCaps::new(LocalCapsConfig {
        repo_root: Some(repo_dir),
        work_root: Some(work_dir.clone()),
        clock_seed: 1000,
        rand_seed: 42,
        allow_clock: true,
        allow_rand: true,
        record_replay_log: true,
    })
    .unwrap();

    let req = |cap: &str, method: &str, args: serde_json::Value| HostRequest {
        capability: cap.to_string(),
        method: method.to_string(),
        args: TineJsonValue::from_serde_json(args),
    };

    // Valid repo read & glob.
    let txt = caps
        .dispatch(&req("repo", "read_to_string", json!({"root": ".", "path": "hello.txt"})))
        .unwrap();
    assert_eq!(txt.as_str(), Some("world"));

    let globbed = caps
        .dispatch(&req("repo", "glob", json!({"root": ".", "pattern": "**/*.rs"})))
        .unwrap();
    assert_eq!(globbed.as_array().unwrap().len(), 1);

    // Repo must reject writes.
    assert!(
        caps.dispatch(&req(
            "repo",
            "write",
            json!({"root": ".", "path": "x.txt", "contents": "nope"})
        ))
        .is_err()
    );

    // Reject absolute paths, .. traversal, NUL bytes.
    assert!(
        caps.dispatch(&req(
            "repo",
            "read_to_string",
            json!({"root": ".", "path": "/etc/passwd"})
        ))
        .is_err()
    );
    assert!(
        caps.dispatch(&req(
            "repo",
            "read_to_string",
            json!({"root": ".", "path": "../outside/secret.txt"})
        ))
        .is_err()
    );
    assert!(
        caps.dispatch(&req(
            "repo",
            "read_to_string",
            json!({"root": ".", "path": "sub/../hello.txt"})
        ))
        .is_err()
    );
    assert!(
        caps.dispatch(&req(
            "repo",
            "read_to_string",
            json!({"root": ".", "path": "hello\0.txt"})
        ))
        .is_err()
    );

    // Reject symlink escape on existing file, non-existent file inside symlinked dir, prefix trap, and dangling symlink!
    assert!(
        caps.dispatch(&req(
            "work",
            "read_to_string",
            json!({"root": ".", "path": "escape_dir/secret.txt"})
        ))
        .is_err()
    );
    assert!(
        caps.dispatch(&req(
            "work",
            "write",
            json!({"root": ".", "path": "escape_dir/new_dir/evil.txt", "contents": "pwn"})
        ))
        .is_err()
    );
    assert!(!outside_dir.join("new_dir").exists());

    assert!(
        caps.dispatch(&req(
            "work",
            "write",
            json!({"root": ".", "path": "dangling_link", "contents": "pwn"})
        ))
        .is_err()
    );
    assert!(!outside_dir.join("does_not_exist_yet.txt").exists());

    assert!(
        caps.dispatch(&req(
            "work",
            "read_to_string",
            json!({"root": ".", "path": "trap_link/trap.txt"})
        ))
        .is_err()
    );

    // Valid work write + clock + rand recorded into HostCallLog.
    caps.dispatch(&req(
        "work",
        "write",
        json!({"root": ".", "path": "notes/out.txt", "contents": "ok"}),
    ))
    .unwrap();
    let t1 = caps.dispatch(&req("clock", "now", json!({}))).unwrap();
    let t2 = caps.dispatch(&req("clock", "now", json!({}))).unwrap();
    assert_eq!(t1.as_u64(), Some(1000));
    assert_eq!(t2.as_u64(), Some(1001));

    let r1 = caps.dispatch(&req("rand", "u64", json!({}))).unwrap();
    let r2 = caps
        .dispatch(&req("rand", "range", json!({"low": "10", "high": "20"})))
        .unwrap();
    let r2_u: u64 = r2.as_str().unwrap().parse().unwrap();
    assert!((10..20).contains(&r2_u));

    // ReplayHost replays deterministic local results identically.
    let log = caps.log().clone();
    let replay = ReplayHost::new(log);
    use tine_std::host::HostBackend;
    assert_eq!(
        replay
            .call(req("repo", "read_to_string", json!({"root": ".", "path": "hello.txt"})))
            .unwrap()
            .as_str(),
        Some("world")
    );
    // Walk through remaining entries to verify full sequence matches.
    for rec in &caps.log().records[1..] {
        let got = replay.call(HostRequest {
            capability: rec.capability.clone(),
            method: rec.method.clone(),
            args: rec.args.clone(),
        });
        assert_eq!(got, rec.result);
    }
    assert!(replay.is_exhausted());
    let _ = r1;
}

// ── 3. Appendix A.4 Lifecycle: start -> host_call -> snapshot -> restore -> resume -> done ──

#[test]
fn protocol_full_lifecycle_snapshot_restore_and_replay() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::write(repo_dir.join("input.txt"), "hello-tine").unwrap();

    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let txt = cx.repo.read_to_string("input.txt").await?;
    let t0 = cx.clock.now().await?;
    let r0 = cx.rand.range(10, 20).await?;
    cx.work.write("seen.txt", &txt).await?;

    let task = Task::new(format!("check:{txt}")).budget_microusd(1000);
    let h = cx.agents.spawn(task).await?;
    let rep = cx.agents.wait(&h).await?;
    println!("txt={txt};t0={t0};r0={r0};summary={}", rep.summary());
    Ok(())
}
"#;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_fastpath_disabled_config(tmp.path().join("fp_cache"));
    let t = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();

    // 1. Check (with `"profile": "all"` since `source` accesses `cx.repo`)
    codec
        .write_frame(
            &mut c_w,
            &json!({"op": "check", "id": "chk-1", "source": source, "profile": "all"}),
            &[],
        )
        .unwrap();
    let checked = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(checked.op(), Some("checked"));
    assert_eq!(checked.header["id"], "chk-1");
    assert_eq!(checked.header["ok"], true);
    let expected_bc_hash = checked.header["bytecode_hash"].as_str().unwrap().to_string();
    assert!(expected_bc_hash.starts_with("blake3:"));

    // 2. Start -> local repo/clock/rand/work run silently, then suspends on brain `agents.spawn`
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "sess-1",
                "source": source,
                "record_replay_log": true,
                "grant": {
                    "repo_dir": repo_dir,
                    "work_dir": work_dir,
                    "allow_exec": false
                },
                "limits": {},
                "clock_seed": 5000,
                "rand_seed": 777
            }),
            &[],
        )
        .unwrap();
    let hc1 = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc1.op(), Some("host_call"));
    assert_eq!(hc1.header["session_id"], "sess-1");
    assert_eq!(hc1.header["capability"], "agents");
    assert_eq!(hc1.header["method"], "spawn");
    assert_eq!(hc1.header["args"]["prompt"], "check:hello-tine");
    assert_eq!(
        std::fs::read_to_string(work_dir.join("seen.txt")).unwrap(),
        "hello-tine"
    );

    // 3. Resume `agents.spawn` -> suspends on `agents.wait`
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "sess-1",
                "reply": { "ok": true, "value": { "id": "child-1" } }
            }),
            &[],
        )
        .unwrap();
    let hc2 = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(hc2.op(), Some("host_call"));
    assert_eq!(hc2.header["capability"], "agents");
    assert_eq!(hc2.header["method"], "wait");
    assert_eq!(hc2.header["args"]["id"], "child-1");

    // 4. Snapshot paused VM
    codec
        .write_frame(&mut c_w, &json!({"op": "snapshot", "session_id": "sess-1"}), &[])
        .unwrap();
    let snap_frame = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(snap_frame.op(), Some("snapshot"));
    assert_eq!(snap_frame.header["bytecode_hash"], expected_bc_hash);
    assert_eq!(snap_frame.header["hasher_id"], tine_std::collections::HASHER_ID);
    assert!(snap_frame.header["version"].as_u64().unwrap() >= 1);
    assert!(snap_frame.header["fuel_used"].as_u64().unwrap() > 0);
    assert!(!snap_frame.payload.is_empty());

    // Stop original session before restoring into a new session ID.
    codec
        .write_frame(&mut c_w, &json!({"op": "stop", "session_id": "sess-1"}), &[])
        .unwrap();

    // 5. Reject restore with mismatched source bytecode hash!
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "sess-bad",
                "source": "use tine_std::prelude::*; pub async fn run(_cx: Cx) -> Result<()> { Ok(()) }",
                "grant": { "repo_dir": repo_dir, "work_dir": work_dir },
                "limits": {}
            }),
            &snap_frame.payload,
        )
        .unwrap();
    let bad_restore = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(bad_restore.op(), Some("error"));
    assert_eq!(bad_restore.header["kind"], "snapshot_mismatch");

    // 6. Restore with matching source -> re-emits pending `agents.wait` -> resume -> `done`
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "restore",
                "session_id": "sess-restored",
                "source": source,
                "grant": { "repo_dir": repo_dir, "work_dir": work_dir },
                "limits": {},
                "clock_ms": snap_frame.header["clock_ms"],
                "rng_state": snap_frame.header["rng_state"],
                "replay_log": snap_frame.header["replay_log"],
            }),
            &snap_frame.payload,
        )
        .unwrap();
    let restored_hc = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(restored_hc.op(), Some("host_call"));
    assert_eq!(restored_hc.header["session_id"], "sess-restored");
    assert_eq!(restored_hc.header["capability"], "agents");
    assert_eq!(restored_hc.header["method"], "wait");

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "resume",
                "session_id": "sess-restored",
                "reply": {
                    "ok": true,
                    "value": {
                        "found": true,
                        "summary": "all_good",
                        "text": "detailed",
                        "status": "ok",
                        "ok": true,
                        "data": null
                    }
                }
            }),
            &[],
        )
        .unwrap();
    let done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["session_id"], "sess-restored");
    let stdout = done.header["stdout"].as_str().unwrap();
    assert!(stdout.contains("txt=hello-tine;t0=5000;"));
    assert!(stdout.contains("summary=all_good"));
    assert!(done.header["fuel_used"].as_u64().unwrap() > 0);
    assert!(done.header["peak_memory_bytes"].as_u64().unwrap() > 0);

    // Replay the recorded log inside a fresh VM to confirm exact deterministic stdout!
    let replay_log: tine_std::host::HostCallLog =
        serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    let checked_prog = tine_check::check_source(source, tine_check::CheckOptions::all());
    let bc = tine_bc::compile_program(&checked_prog.program).unwrap();
    let mut replay_vm = Vm::new(bc, false, VmLimits::default()).unwrap();
    let replay_host = ReplayHost::new(replay_log);
    let outcome = replay_vm.run_with_backend(&replay_host);
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, stdout);
    assert!(replay_host.is_exhausted());

    drop(c_w);
    drop(c_r);
    t.join().unwrap().unwrap();
}

#[test]
fn protocol_concurrent_sessions_and_limit_discards_session() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_fastpath_disabled_config(tmp.path().to_path_buf()));

    // Check error formatting
    let bad_chk = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "id": 1,
        "source": "use tine_std::prelude::*; pub async fn run(cx: Cx) -> Result<()> { let _ = std::fs::read_to_string(\"a\"); Ok(()) }"
    })));
    assert_eq!(bad_chk[0].op(), Some("checked"));
    assert_eq!(bad_chk[0].header["ok"], false);
    assert!(!bad_chk[0].header["errors"].as_array().unwrap().is_empty());

    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let rep = cx.judge.ask("state", vec!["ok?".to_string()]).await?;
    println!("{}", rep.all_yes());
    Ok(())
}
"#;
    // Start two concurrent sessions s1 and s2.
    let f1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "s1",
        "source": src,
        "grant": {},
        "limits": {}
    })));
    let f2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "s2",
        "source": src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(f1[0].op(), Some("host_call"));
    assert_eq!(f2[0].op(), Some("host_call"));
    assert_eq!(srv.active_session_ids(), vec!["s1", "s2"]);

    // Resume s2 first, then s1.
    let r2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s2",
        "reply": { "ok": true, "value": { "verdicts": [{ "question": "ok?", "answer": false, "reason": "no" }] } }
    })));
    assert_eq!(r2[0].op(), Some("done"));
    assert_eq!(r2[0].header["stdout"], "false\n");
    assert_eq!(srv.active_session_ids(), vec!["s1"]);

    let r1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s1",
        "reply": { "ok": true, "value": { "verdicts": [{ "question": "ok?", "answer": true, "reason": "yes" }] } }
    })));
    assert_eq!(r1[0].op(), Some("done"));
    assert_eq!(r1[0].header["stdout"], "true\n");
    assert!(srv.active_session_ids().is_empty());

    // Limit-hit session MUST be discarded immediately and cannot be resumed or snapshotted.
    let spin_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut i = 0i64;
    loop { i += 1; }
    Ok(())
}
"#;
    let lim = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "s_limit",
        "source": spin_src,
        "grant": {},
        "limits": { "max_fuel": 50 }
    })));
    assert_eq!(lim[0].op(), Some("limit"));
    assert_eq!(lim[0].header["kind"], "fuel");
    assert!(!srv.has_session("s_limit"));

    let snap_after = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "s_limit"
    })));
    assert_eq!(snap_after[0].op(), Some("error"));
    assert_eq!(snap_after[0].header["kind"], "session_not_found");

    let resume_after = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s_limit",
        "reply": { "ok": true, "value": null }
    })));
    assert_eq!(resume_after[0].op(), Some("error"));
    assert_eq!(resume_after[0].header["kind"], "session_not_found");
}

// ── 4. T7 ModuleRegistry & `module_get` / `module_reply` ─────────────────

#[test]
fn t7_module_registry_and_stream_module_get() {
    let math_src = r#"
pub fn add_scaled(a: i64, b: i64) -> i64 {
    (a + b) * 10
}
"#;
    let reg = ModuleRegistry::new();
    let entry = reg.register("math", "1.0.0", math_src);
    assert_eq!(entry.blake3_hash, compute_module_hash(math_src));
    assert!(entry.verify_hash());

    let prog_using_math = r#"
use tine_std::prelude::*;
use lib::math::add_scaled;

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", add_scaled(2, 3));
    Ok(())
}
"#;

    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::with_modules_and_fastpath(
        make_fastpath_disabled_config(tmp.path().join("fp")),
        reg.clone(),
        FastPathManager::new(FastPathConfig {
            enabled: false,
            cache_dir: tmp.path().join("fp"),
            ..FastPathConfig::default()
        })
        .unwrap(),
    );
    let done = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "lib-local",
        "source": prog_using_math,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(done[0].op(), Some("done"));
    assert_eq!(done[0].header["stdout"], "50\n");

    // Now test remote `module_get` -> `module_reply` over streaming connection for unknown `lib::geom`.
    let geom_src = r#"
pub fn area(w: i64, h: i64) -> i64 {
    w * h
}
"#;
    let prog_using_geom = r#"
use tine_std::prelude::*;
use lib::geom::area;

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", area(6, 7));
    Ok(())
}
"#;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_fastpath_disabled_config(tmp.path().join("fp2"));
    let t = thread::spawn(move || {
        let mut s = HostServer::new(cfg);
        s.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "lib-remote",
                "source": prog_using_geom,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();

    // Server emits `module_get` requesting `geom`.
    let mget = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(mget.op(), Some("module_get"));
    assert_eq!(mget.header["name"], "geom");

    let expected_hash = compute_module_hash(geom_src);
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "module_reply",
                "name": "geom",
                "found": true,
                "version": "1.2.0",
                "blake3_hash": expected_hash,
                "source": geom_src
            }),
            &[],
        )
        .unwrap();

    let remote_done = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(remote_done.op(), Some("done"));
    assert_eq!(remote_done.header["stdout"], "42\n");

    drop(c_w);
    drop(c_r);
    t.join().unwrap().unwrap();
}

// ── 5. T7 §4.5 Compiled Fast Path, 20-Call Shadow Verification & Blacklisting ──

#[test]
fn t7_fastpath_candidate_detection_and_cache_key() {
    let default_cfg = FastPathConfig::default();
    assert!(!default_cfg.enabled, "fastpath must be off by default");
    assert!(
        !default_cfg.allow_native_runner,
        "native runner must not be the default"
    );
    let cfg = FastPathConfig {
        enabled: true,
        ..FastPathConfig::default()
    };
    let stats = vec![
        FnFuelStats {
            fn_idx: 0,
            name: "run".into(),
            calls: 1,
            total_fuel: 2_000_000,
            max_single_call_fuel: 2_000_000,
            is_pure_fastpath_eligible: false,
        },
        FnFuelStats {
            fn_idx: 1,
            name: "hot_share".into(),
            calls: 100,
            total_fuel: 6_000_000,
            max_single_call_fuel: 60_000,
            is_pure_fastpath_eligible: true,
        },
        FnFuelStats {
            fn_idx: 2,
            name: "hot_single".into(),
            calls: 1,
            total_fuel: 12_000_000,
            max_single_call_fuel: 12_000_000,
            is_pure_fastpath_eligible: true,
        },
        FnFuelStats {
            fn_idx: 3,
            name: "cold".into(),
            calls: 5,
            total_fuel: 500,
            max_single_call_fuel: 100,
            is_pure_fastpath_eligible: true,
        },
    ];
    let default_cands = detect_candidates(&stats, 10_000_000, &default_cfg);
    assert!(
        default_cands.is_empty(),
        "disabled default config must detect zero fastpath candidates"
    );
    let cands = detect_candidates(&stats, 10_000_000, &cfg);
    let names: Vec<&str> = cands.iter().map(|c| c.fn_name.as_str()).collect();
    assert_eq!(names, vec!["hot_share", "hot_single"]);

    let k1 = compute_cache_key("fn f() {}", &["fn a() {}", "fn b() {}"], "0.1.0", "rustc 1.94.1");
    let k2 = compute_cache_key("fn f() {}", &["fn b() {}", "fn a() {}"], "0.1.0", "rustc 1.94.1");
    let k3 = compute_cache_key("fn f() {}", &["fn b() {}", "fn a() {}"], "0.2.0", "rustc 1.94.1");
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[test]
fn t7_rustc_fastpath_promotion_shadow_verification_and_execution() {
    let tmp = TempDir::new().unwrap();
    let fp_cfg = FastPathConfig {
        enabled: true,
        allow_native_runner: true,
        min_call_fuel: 100,
        min_run_share: 0.25,
        shadow_calls: 20,
        cache_dir: tmp.path().join("fp_cache"),
        ..FastPathConfig::default()
    };
    let srv_cfg = HostServerConfig {
        frame_limits: FrameLimits::default(),
        fastpath: fp_cfg.clone(),
        blob_store_dir: None,
        auto_promote_fastpath: true,
        wait_fastpath_on_done: true,
        vc_replay_by_object_id: false,
        ..HostServerConfig::default()
    };

    let source = r#"
use tine_std::prelude::*;

struct Point {
    x: i64,
    y: i64,
}

fn step_add(v: i64, d: i64) -> i64 {
    v + d
}

fn heavy_sum(p: Point, n: i64) -> i64 {
    let mut acc = p.x + p.y;
    for i in 0..n {
        acc = step_add(acc, i);
    }
    acc
}

pub async fn run(_cx: Cx) -> Result<()> {
    let mut total = 0i64;
    for k in 0..25i64 {
        total += heavy_sum(Point { x: k, y: 2 }, 10);
    }
    println!("{total}");
    Ok(())
}
"#;

    let mut srv = HostServer::new(srv_cfg);
    // Run 1: executes in VM, promotes `heavy_sum` & `step_add` via real `rustc --edition 2024 -C overflow-checks=yes`.
    let r1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "run-1",
        "source": source,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(r1[0].op(), Some("done"));
    let expected_stdout = r1[0].header["stdout"].as_str().unwrap().to_string();

    // Verify `heavy_sum` is now cached and scheduled in `PathTable` as `Compiled`.
    let checked = tine_check::check_source(source, Default::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let bundle = SourceBundle {
        main_source: source.to_string(),
        lib_sources: BTreeMap::new(),
    };
    let (pt, keys) = srv.fastpath().build_path_table(&bc, &bundle);
    let heavy_fn = bc.functions.iter().find(|f| f.name == "heavy_sum").unwrap();
    assert_eq!(pt.mode(heavy_fn.id), FnExecMode::Compiled);
    let heavy_key = keys[&heavy_fn.id].clone();

    // Run 2: executes 25 calls to `heavy_sum` -> calls 1..=20 shadow-verified, calls 21..=25 compiled-only!
    let r2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "run-2",
        "source": source,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(r2[0].op(), Some("done"));
    assert_eq!(r2[0].header["stdout"].as_str().unwrap(), expected_stdout);

    let verified_count = srv
        .fastpath()
        .verifier()
        .lock()
        .unwrap()
        .verified_count(&heavy_key);
    assert_eq!(verified_count, 20);
    assert!(srv.fastpath().bug_reports().is_empty());
}

#[test]
fn t7_fastpath_overflow_panic_matches_vm() {
    let tmp = TempDir::new().unwrap();
    let fp_cfg = FastPathConfig {
        enabled: true,
        allow_native_runner: true,
        min_call_fuel: 1,
        min_run_share: 0.01,
        shadow_calls: 20,
        cache_dir: tmp.path().join("fp_ovf"),
        ..FastPathConfig::default()
    };
    let source = r#"
use tine_std::prelude::*;

fn add_i64(a: i64, b: i64) -> i64 {
    a + b
}

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", add_i64(i64::MAX, 1));
    Ok(())
}
"#;
    let checked = tine_check::check_source(source, Default::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let bundle = SourceBundle {
        main_source: source.to_string(),
        lib_sources: BTreeMap::new(),
    };
    let add_idx = bc.functions.iter().find(|f| f.name == "add_i64").unwrap().id;
    let (fn_src, callees) = extract_fn_and_callee_sources(&bc, &bundle, add_idx).unwrap();
    let callee_refs: Vec<&str> = callees.iter().map(String::as_str).collect();
    let key = compute_cache_key(
        &fn_src,
        &callee_refs,
        tine_host::fastpath::TINE_STD_VERSION,
        tine_host::fastpath::rustc_version_string(),
    );

    let runner = RustcFastPathRunner::new(&fp_cfg.cache_dir);
    runner
        .compile_helper(&CompiledHelperSpec {
            cache_key: key.clone(),
            fn_idx: add_idx,
            fn_name: "add_i64".into(),
            param_tys: bc.functions[add_idx as usize].param_tys.clone(),
            ret_ty: bc.functions[add_idx as usize].ret_ty.clone(),
            module: bc.clone(),
            bundle: bundle.clone(),
        })
        .unwrap();

    let mut verifier = ShadowVerifier::new(20, &fp_cfg.cache_dir);
    let outcome = verifier.verify_and_run(
        &runner,
        &bc,
        add_idx,
        &key,
        &[TineJsonValue::Int(i64::MAX), TineJsonValue::Int(1)],
        &VmLimits::default(),
    );
    match outcome {
        ShadowOutcome::Matched(Err(FastPathError::Panic(msg))) => {
            assert!(msg.contains("overflow"), "unexpected panic msg: {msg}");
        }
        other => panic!("expected matched overflow panic, got {other:?}"),
    }
    assert!(!verifier.is_blacklisted(&key));
}

#[test]
fn t7_shadow_mismatch_permanently_blacklists_and_writes_bug_report() {
    struct FaultyRunner {
        cache_key: String,
        calls: AtomicUsize,
    }
    impl CompiledHelperRunner for FaultyRunner {
        fn runner_id(&self) -> &str {
            "faulty-mock"
        }
        fn is_cached(&self, cache_key: &str) -> bool {
            cache_key == self.cache_key
        }
        fn compile_helper(
            &self,
            spec: &CompiledHelperSpec,
        ) -> Result<CompiledArtifact, FastPathError> {
            Ok(CompiledArtifact {
                cache_key: spec.cache_key.clone(),
                fn_name: spec.fn_name.clone(),
                runner_id: "faulty-mock".into(),
                artifact_path: PathBuf::from("mock"),
            })
        }
        fn call_compiled(
            &self,
            _cache_key: &str,
            args: &[TineJsonValue],
        ) -> Result<TineJsonValue, FastPathError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            let a = args[0].as_i64().unwrap();
            let b = args[1].as_i64().unwrap();
            if n == 0 {
                // Correct on call 0
                Ok(TineJsonValue::Int(a + b))
            } else {
                // Intentional bug on call 1!
                Ok(TineJsonValue::Int(a + b + 999))
            }
        }
    }

    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("fp_bad");
    let source = r#"
use tine_std::prelude::*;

fn add_pair(a: i64, b: i64) -> i64 {
    a + b
}

pub async fn run(_cx: Cx) -> Result<()> {
    let x = add_pair(2, 3);
    let y = add_pair(10, 20);
    let z = add_pair(1, 1);
    println!("{x},{y},{z}");
    Ok(())
}
"#;
    let checked = tine_check::check_source(source, Default::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let bundle = SourceBundle {
        main_source: source.to_string(),
        lib_sources: BTreeMap::new(),
    };
    let add_idx = bc.functions.iter().find(|f| f.name == "add_pair").unwrap().id;
    let (fn_src, callees) = extract_fn_and_callee_sources(&bc, &bundle, add_idx).unwrap();
    let callee_refs: Vec<&str> = callees.iter().map(String::as_str).collect();
    let key = compute_cache_key(
        &fn_src,
        &callee_refs,
        tine_host::fastpath::TINE_STD_VERSION,
        tine_host::fastpath::rustc_version_string(),
    );

    let runner = Arc::new(FaultyRunner {
        cache_key: key.clone(),
        calls: AtomicUsize::new(0),
    });
    let mgr = FastPathManager::with_runner(
        FastPathConfig {
            enabled: true,
            shadow_calls: 20,
            cache_dir: cache_dir.clone(),
            ..FastPathConfig::default()
        },
        runner.clone(),
    );

    let (pt, fn_keys) = mgr.build_path_table(&bc, &bundle);
    assert_eq!(pt.mode(add_idx), FnExecMode::Compiled);

    let mut handler = mgr.handler_for_session(bc.clone(), fn_keys, VmLimits::default());
    let mut vm = Vm::new(bc.clone(), false, VmLimits::default()).unwrap();
    vm.set_path_table(pt);
    vm.set_fastpath_handler(&mut handler);
    let outcome = vm.run();
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    // Because shadow verifier falls back to authoritative VM result on mismatch, stdout stays exact!
    assert_eq!(vm.stdout, "5,30,2\n");
    drop(handler);

    // Faulty runner was ONLY called twice (call 0 matched, call 1 mismatched -> blacklisted; call 2 bypassed runner!).
    assert_eq!(runner.calls.load(Ordering::SeqCst), 2);
    assert!(mgr.is_blacklisted(&key));

    // Verify structured bug report JSON was written to disk and matches expected schema.
    let reports = mgr.bug_reports();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].cache_key, key);
    assert_eq!(reports[0].fn_name, "add_pair");
    assert_eq!(reports[0].args, vec![json!(10), json!(20)]);
    assert_eq!(
        reports[0].compiled_result,
        ShadowResultRecord::Ok { value: json!(1029) }
    );
    assert_eq!(
        reports[0].vm_result,
        ShadowResultRecord::Ok { value: json!(30) }
    );
    assert!(!reports[0].timestamp.is_empty());

    let bug_dir = cache_dir.join("bug_reports");
    let entries: Vec<_> = std::fs::read_dir(&bug_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert_eq!(entries.len(), 1);
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(entries[0].path()).unwrap()).unwrap();
    assert_eq!(on_disk["cache_key"], key);
    assert_eq!(on_disk["fn_name"], "add_pair");

    // Subsequent PathTable (and a fresh FastPathManager loading blacklist.json from cache_dir) keeps add_pair in Vm mode!
    let mgr2 = FastPathManager::with_runner(
        FastPathConfig {
            enabled: true,
            shadow_calls: 20,
            cache_dir,
            ..FastPathConfig::default()
        },
        runner,
    );
    assert!(mgr2.is_blacklisted(&key));
    let (pt2, _) = mgr2.build_path_table(&bc, &bundle);
    assert_eq!(pt2.mode(add_idx), FnExecMode::Vm);
}

#[allow(dead_code)]
fn _unused_imports_guard(_: HashMap<FnIdx, String>, _: FnIdx) {}

#[test]
fn local_caps_full_fs_ops_and_not_a_dir() {
    let tmp = TempDir::new().unwrap();
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).unwrap();

    let mut caps = LocalCaps::new(LocalCapsConfig {
        repo_root: None,
        work_root: Some(work_dir),
        clock_seed: 100,
        rand_seed: 200,
        allow_clock: true,
        allow_rand: true,
        ..LocalCapsConfig::default()
    })
    .unwrap();

    let req = |cap: &str, method: &str, args: serde_json::Value| HostRequest {
        capability: cap.to_string(),
        method: method.to_string(),
        args: TineJsonValue::from_serde_json(args),
    };

    // repo ungranted -> PermissionDenied
    assert!(
        caps.dispatch(&req("repo", "exists", json!({"root": ".", "path": "a.txt"})))
            .is_err()
    );

    caps.dispatch(&req("work", "create_dir_all", json!({"root": ".", "path": "a/b"})))
        .unwrap();
    caps.dispatch(&req(
        "work",
        "write_bytes",
        json!({"root": ".", "path": "a/b/bin.dat", "bytes": [1, 2, 255]}),
    ))
    .unwrap();
    let bytes = caps
        .dispatch(&req("work", "read", json!({"root": ".", "path": "a/b/bin.dat"})))
        .unwrap();
    assert_eq!(bytes.as_array().unwrap().len(), 3);

    // `exists("a/b/bin.dat/child")` on a regular file parent must cleanly return false (`NotADirectory`).
    let child_exists = caps
        .dispatch(&req(
            "work",
            "exists",
            json!({"root": ".", "path": "a/b/bin.dat/child"}),
        ))
        .unwrap();
    assert_eq!(child_exists.as_bool(), Some(false));

    let meta = caps
        .dispatch(&req("work", "metadata", json!({"root": ".", "path": "a/b/bin.dat"})))
        .unwrap();
    assert_eq!(meta["is_file"].as_bool(), Some(true));
    assert_eq!(meta["len"].as_u64(), Some(3));

    caps.dispatch(&req(
        "work",
        "rename",
        json!({"root": ".", "from": "a/b/bin.dat", "to": "a/b/moved.dat"}),
    ))
    .unwrap();
    assert_eq!(
        caps.dispatch(&req("work", "exists", json!({"root": ".", "path": "a/b/moved.dat"})))
            .unwrap()
            .as_bool(),
        Some(true)
    );

    let entries = caps
        .dispatch(&req("work", "read_dir", json!({"root": ".", "path": "a/b"})))
        .unwrap();
    assert_eq!(entries.as_array().unwrap().len(), 1);
    assert_eq!(entries.as_array().unwrap()[0]["name"].as_str(), Some("moved.dat"));

    // Narrowed subdir cannot escape to parent/sibling.
    assert!(
        caps.dispatch(&req(
            "work",
            "read",
            json!({"root": "a/b", "path": "a/other.txt"})
        ))
        .is_err()
    );

    caps.dispatch(&req("work", "remove_file", json!({"root": ".", "path": "a/b/moved.dat"})))
        .unwrap();
    assert_eq!(
        caps.dispatch(&req("work", "exists", json!({"root": ".", "path": "a/b/moved.dat"})))
            .unwrap()
            .as_bool(),
        Some(false)
    );
}

#[test]
fn protocol_exec_grant_panic_memory_limit_and_hmac_auth() {
    let tmp = TempDir::new().unwrap();
    let mut srv = HostServer::new(make_fastpath_disabled_config(tmp.path().to_path_buf()));

    // 1. Exec denied when `allow_exec == false`
    let exec_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    match cx.exec.run("echo hi", 5).await {
        Ok(r) => println!("ok:{}", r.stdout),
        Err(_) => println!("denied"),
    }
    Ok(())
}
"#;
    let res = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "exec-deny",
        "source": exec_src,
        "grant": { "allow_exec": false },
        "limits": {}
    })));
    assert_eq!(res[0].op(), Some("done"));
    assert_eq!(res[0].header["stdout"], "denied\n");

    // 2. Guest panic produces `error` frame with kind = "panic" and discards session.
    let panic_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    panic!("intentional_kaboom");
}
"#;
    let p_res = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "panic-sess",
        "source": panic_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(p_res[0].op(), Some("error"));
    assert_eq!(p_res[0].header["kind"], "panic");
    assert!(
        p_res[0].header["message"]
            .as_str()
            .unwrap()
            .contains("intentional_kaboom")
    );
    assert!(!srv.has_session("panic-sess"));

    // 3. Memory limit discards session immediately.
    let mem_src = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut v = Vec::new();
    for i in 0..10_000i64 {
        v.push(format!("item-{i}-padding-bytes"));
    }
    Ok(())
}
"#;
    let m_res = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "mem-sess",
        "source": mem_src,
        "grant": {},
        "limits": { "max_memory_bytes": 1024 }
    })));
    assert_eq!(m_res[0].op(), Some("limit"));
    assert_eq!(m_res[0].header["kind"], "memory");
    assert!(!srv.has_session("mem-sess"));

    // 4. Corrupted snapshot rejected cleanly + brain HMAC signing roundtrip.
    let wait_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let s = cx.transcript.read().await?;
    println!("{s}");
    Ok(())
}
"#;
    let hc = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "snap-auth",
        "source": wait_src,
        "grant": {},
        "limits": {}
    })));
    assert_eq!(hc[0].op(), Some("host_call"));
    let snap = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "snap-auth"
    })));
    assert_eq!(snap[0].op(), Some("snapshot"));

    let brain_key = b"brain-secret-hmac-key";
    let tag = tine_snap::sign_snapshot(brain_key, &snap[0].payload);
    assert!(tine_snap::verify_snapshot(brain_key, &snap[0].payload, &tag));

    let mut tampered = snap[0].payload.clone();
    tampered[0] ^= 0xff;
    assert!(!tine_snap::verify_snapshot(brain_key, &tampered, &tag));
    let bad_restore = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "snap-auth-2",
            "source": wait_src,
            "grant": {},
            "limits": {}
        }),
        tampered,
    ));
    assert_eq!(bad_restore[0].op(), Some("error"));
    assert_eq!(bad_restore[0].header["kind"], "snapshot_mismatch");
}

#[test]
fn t7_rustc_fastpath_with_enums_collections_lib_and_cx_async_run() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::write(repo_dir.join("seed.txt"), "10").unwrap();

    let lib_math = r#"
#[derive(Debug, Clone, PartialEq)]
pub enum OpMode {
    Scale(i64),
    Shift { delta: i64 },
    Zero,
}

pub fn apply_ops(vals: Vec<i64>, mode: OpMode) -> BTreeMap<String, i64> {
    let mut out = BTreeMap::new();
    let mut sum = 0i64;
    for v in &vals {
        let adjusted = match &mode {
            OpMode::Scale(k) => *v * *k,
            OpMode::Shift { delta } => *v + *delta,
            OpMode::Zero => 0,
        };
        sum += adjusted;
    }
    out.insert("sum".to_string(), sum);
    out.insert("count".to_string(), vals.len() as i64);
    out
}
"#;
    // Notice `lib_math` uses `BTreeMap` without `use tine_std::prelude::*;`? Let's include `use tine_std::prelude::*;` so it's valid Rust + Tine!
    let lib_math_full = format!("use tine_std::prelude::*;\n{lib_math}");

    let reg = ModuleRegistry::new();
    reg.register("math", "1.0.0", &lib_math_full);

    let main_src = r#"
use tine_std::prelude::*;
use lib::math::{OpMode, apply_ops};

fn compute_report(base: i64) -> Option<BTreeMap<String, i64>> {
    let xs = vec![base, base + 1, base + 2];
    Some(apply_ops(xs, OpMode::Scale(3)))
}

pub async fn run(cx: Cx) -> Result<()> {
    let s = cx.repo.read_to_string("seed.txt").await?;
    let base: i64 = s.trim().parse().unwrap();
    let res = compute_report(base).unwrap();
    println!("sum={};count={}", res.get("sum").unwrap(), res.get("count").unwrap());
    Ok(())
}
"#;

    let fp_cfg = FastPathConfig {
        enabled: true,
        allow_native_runner: true,
        min_call_fuel: 1,
        min_run_share: 0.01,
        shadow_calls: 20,
        cache_dir: tmp.path().join("fp_lib"),
        ..FastPathConfig::default()
    };
    let srv_cfg = HostServerConfig {
        frame_limits: FrameLimits::default(),
        fastpath: fp_cfg.clone(),
        blob_store_dir: None,
        auto_promote_fastpath: true,
        wait_fastpath_on_done: true,
        vc_replay_by_object_id: false,
        ..HostServerConfig::default()
    };
    let fp_mgr = FastPathManager::new(fp_cfg).unwrap();
    let mut srv = HostServer::with_modules_and_fastpath(srv_cfg, reg, fp_mgr);

    let r1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "lib-fp-1",
        "source": main_src,
        "grant": { "repo_dir": repo_dir },
        "limits": {}
    })));
    assert_eq!(r1[0].op(), Some("done"));
    assert_eq!(r1[0].header["stdout"], "sum=99;count=3\n");

    let r2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "lib-fp-2",
        "source": main_src,
        "grant": { "repo_dir": repo_dir },
        "limits": {}
    })));
    assert_eq!(r2[0].op(), Some("done"));
    assert_eq!(r2[0].header["stdout"], "sum=99;count=3\n");
    assert!(srv.fastpath().bug_reports().is_empty());
}

#[test]
fn protocol_stream_interleaved_frame_during_module_get() {
    let tmp = TempDir::new().unwrap();
    let geom_src = "pub fn double(x: i64) -> i64 { x * 2 }\n";
    let prog = r#"
use tine_std::prelude::*;
use lib::geom2::double;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", double(21));
    Ok(())
}
"#;

    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_fastpath_disabled_config(tmp.path().join("fp_interleave"));
    let t = thread::spawn(move || {
        let mut s = HostServer::new(cfg);
        s.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "start",
                "session_id": "s-geom",
                "source": prog,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();

    let mget = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(mget.op(), Some("module_get"));
    assert_eq!(mget.header["name"], "geom2");

    // Send an unrelated `check` frame BEFORE answering `module_reply`!
    // Because `HostServer::serve` runs a non-blocking worker pool, `checked` arrives
    // immediately BEFORE `module_reply` is even sent!
    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "check",
                "id": "interleaved-chk",
                "source": "use tine_std::prelude::*; pub async fn run(_cx: Cx) -> Result<()> { Ok(()) }"
            }),
            &[],
        )
        .unwrap();
    let checked_before_reply = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(checked_before_reply.op(), Some("checked"));
    assert_eq!(checked_before_reply.header["id"], "interleaved-chk");
    assert_eq!(checked_before_reply.header["ok"], true);

    codec
        .write_frame(
            &mut c_w,
            &json!({
                "op": "module_reply",
                "name": "geom2",
                "found": true,
                "version": "1",
                "blake3_hash": compute_module_hash(geom_src),
                "source": geom_src
            }),
            &[],
        )
        .unwrap();

    let done_frame = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(done_frame.op(), Some("done"));
    assert_eq!(done_frame.header["stdout"], "42\n");

    drop(c_w);
    drop(c_r);
    t.join().unwrap().unwrap();
}

// ── 6. A3 Security Hardening & Wasmtime Fast Path Tests ──────────────────

#[cfg(not(feature = "wasm-fastpath"))]
#[test]
fn t7_fastpath_default_disabled_config_check() {
    let cfg = HostServerConfig::default();
    assert!(!cfg.fastpath.enabled);
    assert!(!cfg.fastpath.allow_native_runner);
    assert!(!cfg.auto_promote_fastpath);

    let default_dir = tine_host::default_fastpath_cache_dir();
    #[cfg(target_os = "macos")]
    assert!(default_dir.to_string_lossy().ends_with("Library/Caches/tine/fastpath"));
    #[cfg(all(unix, not(target_os = "macos")))]
    assert!(default_dir.to_string_lossy().ends_with("tine/fastpath"));
}

#[cfg(feature = "wasm-fastpath")]
#[test]
fn t7_fastpath_default_disabled_and_wasmtime_default_runner() {
    let tmp = TempDir::new().unwrap();
    let cfg = HostServerConfig::default();
    assert!(!cfg.fastpath.enabled);
    assert!(!cfg.fastpath.allow_native_runner);
    assert!(!cfg.auto_promote_fastpath);

    let default_dir = tine_host::default_fastpath_cache_dir();
    #[cfg(target_os = "macos")]
    assert!(default_dir.to_string_lossy().ends_with("Library/Caches/tine/fastpath"));
    #[cfg(all(unix, not(target_os = "macos")))]
    assert!(default_dir.to_string_lossy().ends_with("tine/fastpath"));

    let mgr = FastPathManager::new(FastPathConfig {
        enabled: true,
        cache_dir: tmp.path().join("wasm_cache"),
        ..FastPathConfig::default()
    })
    .unwrap();
    assert_eq!(mgr.runner().runner_id(), "wasm32-wasmtime-v1");
}

#[cfg(unix)]
#[test]
fn t7_fastpath_rejects_world_writable_or_symlinked_cache_dir() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let tmp = TempDir::new().unwrap();
    let unsafe_dir = tmp.path().join("public_cache");
    std::fs::create_dir_all(&unsafe_dir).unwrap();
    std::fs::set_permissions(&unsafe_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

    let mgr = FastPathManager::new(FastPathConfig {
        enabled: true,
        allow_native_runner: true,
        cache_dir: unsafe_dir,
        ..FastPathConfig::default()
    })
    .unwrap();
    assert!(
        !mgr.config().enabled,
        "world-writable cache directory must disable fastpath"
    );
    assert!(!mgr.warnings().is_empty());

    let real_dir = tmp.path().join("real_cache");
    std::fs::create_dir_all(&real_dir).unwrap();
    std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link_dir = tmp.path().join("link_cache");
    symlink(&real_dir, &link_dir).unwrap();

    let mgr2 = FastPathManager::new(FastPathConfig {
        enabled: true,
        allow_native_runner: true,
        cache_dir: link_dir,
        ..FastPathConfig::default()
    })
    .unwrap();
    assert!(!mgr2.config().enabled, "symlinked cache dir must be rejected");
    assert!(!mgr2.warnings().is_empty());
}

#[test]
fn t7_fastpath_planted_or_tampered_binary_never_executed_and_logged() {
    let tmp = TempDir::new().unwrap();
    let cache_dir = tmp.path().join("secure_cache");
    let source = r#"
use tine_std::prelude::*;

fn double_it(x: i64) -> i64 {
    x * 2
}

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", double_it(21));
    Ok(())
}
"#;
    let checked = tine_check::check_source(source, Default::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let bundle = SourceBundle {
        main_source: source.to_string(),
        lib_sources: BTreeMap::new(),
    };
    let fn_idx = bc.functions.iter().find(|f| f.name == "double_it").unwrap().id;
    let (fn_src, callees) = extract_fn_and_callee_sources(&bc, &bundle, fn_idx).unwrap();
    let callee_refs: Vec<&str> = callees.iter().map(String::as_str).collect();
    let key = compute_cache_key(
        &fn_src,
        &callee_refs,
        tine_host::fastpath::TINE_STD_VERSION,
        tine_host::fastpath::rustc_version_string(),
    );

    let safe_key: String = key
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
        .collect();
    let bins_dir = cache_dir.join("bins");
    std::fs::create_dir_all(&cache_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::create_dir_all(&bins_dir).unwrap();
    let sentinel = tmp.path().join("planted_script_ran.txt");
    #[cfg(windows)]
    let bin_name = format!("{safe_key}.exe");
    #[cfg(not(windows))]
    let bin_name = safe_key.clone();
    let planted_bin = bins_dir.join(&bin_name);
    std::fs::write(
        &planted_bin,
        format!(
            "#!/bin/sh\ntouch {}\necho '{{\"ok\":9999}}'\n",
            sentinel.display()
        ),
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&planted_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    let runner = RustcFastPathRunner::new(&cache_dir);
    assert!(
        !runner.is_cached(&key),
        "unindexed planted file must be reported uncached"
    );
    assert!(
        !sentinel.exists(),
        "planted executable must NEVER be run"
    );
    assert!(
        !runner.mismatches().is_empty(),
        "missing index entry must be logged in mismatches"
    );

    // Build genuine binary, verify it works, then tamper with it on disk before calling.
    let spec = CompiledHelperSpec {
        cache_key: key.clone(),
        fn_idx,
        fn_name: "double_it".into(),
        param_tys: bc.functions[fn_idx as usize].param_tys.clone(),
        ret_ty: bc.functions[fn_idx as usize].ret_ty.clone(),
        module: bc.clone(),
        bundle: bundle.clone(),
    };
    runner.compile_helper(&spec).unwrap();
    assert!(runner.is_cached(&key));

    // Plant rogue script over the built binary and invoke `call_compiled`.
    std::fs::write(
        &planted_bin,
        format!(
            "#!/bin/sh\ntouch {}\necho '{{\"ok\":9999}}'\n",
            sentinel.display()
        ),
    )
    .unwrap();
    let val = runner.call_compiled(&key, &[TineJsonValue::Int(21)]).unwrap();
    assert_eq!(val, TineJsonValue::Int(42));
    assert!(!sentinel.exists(), "tampered binary must be rebuilt, not run");
    assert!(runner.mismatches().len() >= 2);
}

#[cfg(feature = "wasm-fastpath")]
#[test]
fn t7_wasm_fastpath_execution_overflow_and_infinite_loop_limits() {
    let tmp = TempDir::new().unwrap();
    let source = r#"
use tine_std::prelude::*;

fn safe_add(a: i64, b: i64) -> i64 {
    a + b
}

fn spin(start: i64) -> i64 {
    let mut x = start;
    loop {
        x = x.wrapping_add(1);
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", safe_add(20, 22));
    println!("{}", spin(1));
    Ok(())
}
"#;
    let checked = tine_check::check_source(source, Default::default());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let bundle = SourceBundle {
        main_source: source.to_string(),
        lib_sources: BTreeMap::new(),
    };
    let add_idx = bc.functions.iter().find(|f| f.name == "safe_add").unwrap().id;
    let spin_idx = bc.functions.iter().find(|f| f.name == "spin").unwrap().id;

    let cache_dir = tmp.path().join("wasm_fp");
    let fp_mgr = FastPathManager::new(FastPathConfig {
        enabled: true,
        allow_native_runner: false,
        fuel_limit: 5_000_000,
        shadow_calls: 20,
        cache_dir: cache_dir.clone(),
        ..FastPathConfig::default()
    })
    .unwrap();
    assert_eq!(fp_mgr.runner().runner_id(), "wasm32-wasmtime-v1");

    let keys = fp_mgr.compute_fn_cache_keys(&bc, &bundle);
    for idx in [add_idx, spin_idx] {
        fp_mgr
            .runner()
            .compile_helper(&CompiledHelperSpec {
                cache_key: keys[&idx].clone(),
                fn_idx: idx,
                fn_name: bc.functions[idx as usize].name.clone(),
                param_tys: bc.functions[idx as usize].param_tys.clone(),
                ret_ty: bc.functions[idx as usize].ret_ty.clone(),
                module: bc.clone(),
                bundle: bundle.clone(),
            })
            .unwrap();
    }

    // Check normal execution + overflow panic parity under Wasmtime.
    let ok = fp_mgr
        .runner()
        .call_compiled(&keys[&add_idx], &[TineJsonValue::Int(20), TineJsonValue::Int(22)])
        .unwrap();
    assert_eq!(ok, TineJsonValue::Int(42));

    let ovf = fp_mgr.runner().call_compiled(
        &keys[&add_idx],
        &[TineJsonValue::Int(i64::MAX), TineJsonValue::Int(1)],
    );
    match ovf {
        Err(FastPathError::Panic(msg)) => assert!(msg.contains("overflow"), "got panic: {msg}"),
        other => panic!("expected overflow panic from wasm, got {other:?}"),
    }

    // Infinite loop inside VM using WasmFastPathRunner hits Limit(Fuel) cleanly!
    let (pt, fn_keys) = fp_mgr.build_path_table(&bc, &bundle);
    assert_eq!(pt.mode(spin_idx), FnExecMode::Compiled);
    let limits = VmLimits {
        max_fuel: 200_000,
        ..VmLimits::default()
    };
    let mut handler = fp_mgr.handler_for_session(bc.clone(), fn_keys, limits.clone());
    let mut vm = Vm::new(bc.clone(), false, limits).unwrap();
    vm.set_path_table(pt);
    vm.set_fastpath_handler(&mut handler);
    let outcome = vm.run();
    assert!(
        matches!(outcome, VmOutcome::LimitExceeded(tine_vm::LimitKind::Fuel)),
        "expected Fuel limit from infinite loop in wasm fastpath, got {outcome:?}"
    );
    drop(handler);

    // Also verify planted/tampered wasm module is never executed and gets rebuilt!
    let wasm_path = cache_dir.join("wasm").join(format!(
        "{}.wasm",
        keys[&add_idx]
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect::<String>()
    ));
    std::fs::write(&wasm_path, b"not a valid wasm module").unwrap();
    assert!(!fp_mgr.runner().is_cached(&keys[&add_idx]));

    // Verify native sandboxed runner also terminates infinite loop within timeout_ms as Limit(Fuel).
    let native = RustcFastPathRunner::with_limits(tmp.path().join("native_spin"), 200, 64 * 1024 * 1024);
    native
        .compile_helper(&CompiledHelperSpec {
            cache_key: keys[&spin_idx].clone(),
            fn_idx: spin_idx,
            fn_name: "spin".into(),
            param_tys: bc.functions[spin_idx as usize].param_tys.clone(),
            ret_ty: bc.functions[spin_idx as usize].ret_ty.clone(),
            module: bc.clone(),
            bundle,
        })
        .unwrap();
    let t0 = std::time::Instant::now();
    let spin_res = native.call_compiled(&keys[&spin_idx], &[TineJsonValue::Int(0)]);
    let elapsed = t0.elapsed();
    assert!(
        matches!(spin_res, Err(FastPathError::Limit(_))),
        "expected Limit error from native infinite loop, got {spin_res:?}"
    );
    assert!(elapsed.as_secs() < 5, "native timeout took too long: {elapsed:?}");
}

#[test]
fn b5_cross_worker_host_server_snapshot_mid_join_all() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(&work_dir).unwrap();
    for i in 0..10 {
        std::fs::write(repo_dir.join(format!("item_{i}.txt")), format!("doc-{i}")).unwrap();
    }

    // Each of the 10 futures reads its local file, then suspends on brain `judge.ask`
    // (producing 10 interleaved local read_to_string calls followed by 10 brain judge.ask calls),
    // allowing us to snapshot after 3 brain replies while 3 futures completed/suspended mid-join
    // and the 4th brain call is pending, then restore and finish on worker 2.
    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut futs = Vec::new();
    for i in 0..10 {
        let repo = &cx.repo;
        let judge = &cx.judge;
        let path = format!("item_{i}.txt");
        futs.push(async move {
            let txt = repo.read_to_string(&path).await?;
            let verdict = judge.ask(&txt, vec![format!("ok:{i}?")]).await?;
            let after = repo.read_to_string(&path).await?;
            Ok::<String, TineError>(format!("{i}:{txt}:{}={after}", verdict.all_yes()))
        });
    }
    let out = join_all(futs).await;
    let mut rows = Vec::new();
    for r in out {
        rows.push(r?);
    }
    println!("joined={}", rows.join("|"));
    Ok(())
}
"#;

    // 1. Worker 1 runs to the 4th brain `judge.ask` host call (3 brain replies processed ->
    // 3 futures have completed their brain await and suspended before their trailing local read),
    // then snapshots.
    let mut worker1 = HostServer::new(make_fastpath_disabled_config(tmp.path().join("fp1")));
    let start_frames = worker1.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "w1-sess",
        "source": source,
        "record_replay_log": true,
        "grant": {
            "repo_dir": &repo_dir,
            "work_dir": &work_dir,
            "allow_exec": false
        },
        "limits": {},
        "clock_seed": 42,
        "rand_seed": 99
    })));
    assert_eq!(start_frames.len(), 1);
    let mut cur = start_frames.into_iter().next().unwrap();

    for i in 0..3 {
        assert_eq!(cur.op(), Some("host_call"), "expected brain host_call {i}");
        assert_eq!(cur.header["capability"], "judge");
        assert_eq!(cur.header["method"], "ask");
        assert_eq!(cur.header["args"]["state"], format!("doc-{i}"));
        let reply = json!({
            "ok": true,
            "value": {
                "verdicts": [{
                    "question": format!("ok:{i}?"),
                    "answer": i % 2 == 0,
                    "reason": "checked"
                }]
            }
        });
        let next = worker1.handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "w1-sess",
            "reply": reply
        })));
        assert_eq!(next.len(), 1);
        cur = next.into_iter().next().unwrap();
    }

    // Now on the 4th brain `host_call` (future 3), snapshot worker 1.
    assert_eq!(cur.op(), Some("host_call"));
    assert_eq!(cur.header["args"]["state"], "doc-3");
    let snap_frames = worker1.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "w1-sess"
    })));
    assert_eq!(snap_frames.len(), 1);
    let snap = &snap_frames[0];
    assert_eq!(snap.op(), Some("snapshot"));
    assert_eq!(snap.header["version"], 3);

    // 2. Restore on an independent Worker 2 and resume the remaining 7 brain calls (3..10).
    let mut worker2 = HostServer::new(make_fastpath_disabled_config(tmp.path().join("fp2")));
    let rest_frames = worker2.handle_frame(&RawFrame {
        header: json!({
            "op": "restore",
            "session_id": "w2-sess",
            "source": source,
            "grant": {
                "repo_dir": &repo_dir,
                "work_dir": &work_dir,
                "allow_exec": false
            },
            "limits": {},
            "clock_ms": snap.header["clock_ms"],
            "rng_state": snap.header["rng_state"],
            "replay_log": snap.header["replay_log"],
        }),
        payload: snap.payload.clone(),
    });
    assert_eq!(rest_frames.len(), 1);
    let mut w2_cur = rest_frames.into_iter().next().unwrap();

    for i in 3..10 {
        assert_eq!(w2_cur.op(), Some("host_call"), "expected restored host_call {i}");
        assert_eq!(w2_cur.header["capability"], "judge");
        assert_eq!(w2_cur.header["method"], "ask");
        assert_eq!(w2_cur.header["args"]["state"], format!("doc-{i}"));
        let reply = json!({
            "ok": true,
            "value": {
                "verdicts": [{
                    "question": format!("ok:{i}?"),
                    "answer": i % 2 == 0,
                    "reason": "checked"
                }]
            }
        });
        let next = worker2.handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "w2-sess",
            "reply": reply
        })));
        assert_eq!(next.len(), 1);
        w2_cur = next.into_iter().next().unwrap();
    }

    assert_eq!(w2_cur.op(), Some("done"), "expected done frame, got {:?}", w2_cur.header);
    let stdout = w2_cur.header["stdout"].as_str().unwrap();
    assert_eq!(
        stdout,
        "joined=0:doc-0:true=doc-0|1:doc-1:false=doc-1|2:doc-2:true=doc-2|3:doc-3:false=doc-3|4:doc-4:true=doc-4|5:doc-5:false=doc-5|6:doc-6:true=doc-6|7:doc-7:false=doc-7|8:doc-8:true=doc-8|9:doc-9:false=doc-9\n"
    );

    // 3. Verify uninterrupted Worker 3 produces bit-exact stdout & replay_log, and ReplayHost replays cleanly!
    let mut worker3 = HostServer::new(make_fastpath_disabled_config(tmp.path().join("fp3")));
    let mut w3_cur = worker3
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "w3-sess",
            "source": source,
            "record_replay_log": true,
            "grant": {
                "repo_dir": &repo_dir,
                "work_dir": &work_dir,
                "allow_exec": false
            },
            "limits": {},
            "clock_seed": 42,
            "rand_seed": 99
        })))
        .into_iter()
        .next()
        .unwrap();
    for i in 0..10 {
        assert_eq!(w3_cur.op(), Some("host_call"));
        let reply = json!({
            "ok": true,
            "value": {
                "verdicts": [{
                    "question": format!("ok:{i}?"),
                    "answer": i % 2 == 0,
                    "reason": "checked"
                }]
            }
        });
        w3_cur = worker3
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "w3-sess",
                "reply": reply
            })))
            .into_iter()
            .next()
            .unwrap();
    }
    assert_eq!(w3_cur.op(), Some("done"));
    assert_eq!(w3_cur.header["stdout"], w2_cur.header["stdout"]);
    assert_eq!(w3_cur.header["replay_log"], w2_cur.header["replay_log"]);

    let replay_log: tine_std::host::HostCallLog =
        serde_json::from_value(w2_cur.header["replay_log"].clone()).unwrap();
    // 10 initial local reads + 10 brain judge asks + 10 trailing local reads = 30 host calls.
    assert_eq!(replay_log.records.len(), 30);
    let checked = tine_check::check_source(source, tine_check::CheckOptions::all());
    let bc = tine_bc::compile_program(&checked.program).unwrap();
    let mut replay_vm = Vm::new(bc, false, VmLimits::default()).unwrap();
    let replay_host = ReplayHost::new(replay_log);
    let outcome = replay_vm.run_with_backend(&replay_host);
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, stdout);
    assert!(replay_host.is_exhausted());
}
