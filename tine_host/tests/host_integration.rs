use std::io::{Cursor, Read, Write};
use std::sync::mpsc;
use std::thread;

use serde_json::json;
use tempfile::TempDir;
use tine_host::frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec, FrameError, PROTOCOL_NAME,
    PROTOCOL_VERSION_JSON, RawFrame, check_json_depth,
};
use tine_host::local_caps::{LocalCaps, LocalCapsConfig};
use tine_host::modules::{ModuleRegistry, compute_module_hash};
use tine_host::server::{HostServer, HostServerConfig};
use tine_std::host::{HostRequest, ReplayHost};
use tine_std::json::Value as TineJsonValue;
use tine_vm::{Vm, VmLimits, VmOutcome};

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

fn make_default_server_config() -> HostServerConfig {
    HostServerConfig::default()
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
    let cfg = make_default_server_config();
    let t = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });

    let codec = FrameCodec::default();
    let welcome = codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    assert_eq!(welcome["op"], "welcome");
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION_JSON);
    assert_eq!(welcome["protocol"], PROTOCOL_NAME);
    drop(c_w);
    drop(c_r);
    t.join().unwrap().unwrap();

    // Bad version closes handshake with error.
    let ((c_r2, mut c_w2), (mut s_r2, mut s_w2)) = duplex_pipes();
    let cfg2 = make_default_server_config();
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
    let cfg = make_default_server_config();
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
    let mut srv = HostServer::new(make_default_server_config());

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
    let rep = cx.judge.ask(JsonValue::String("state".to_string()), vec![JudgeQuestion::noul("q1", "ok?")], None).await?;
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
        "reply": {
            "ok": true,
            "value": {
                "answers": {
                    "q1": { "id": "q1", "type": "noul", "answer": "no", "prob": 0.99, "calibrated": true }
                },
                "calibrated": true,
                "backend": "test",
                "cached": false,
                "latency_ms": 1
            }
        }
    })));
    assert_eq!(r2[0].op(), Some("done"));
    assert_eq!(r2[0].header["stdout"], "false\n");
    assert_eq!(srv.active_session_ids(), vec!["s1"]);

    let r1 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s1",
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
    assert_eq!(r1[0].op(), Some("done"));
    assert_eq!(r1[0].header["stdout"], "true\n");
    assert!(srv.active_session_ids().is_empty());

    // Recoverable `fuel_exhausted` session is retained for snapshot/restore, rejects direct
    // resume with `limit_exhausted`, and is removed once stopped.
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
    assert_eq!(lim[0].header["kind"], "fuel_exhausted");
    assert_eq!(lim[0].header["recoverable"], true);
    assert!(srv.has_session("s_limit"));

    let snap_after = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "s_limit"
    })));
    assert_eq!(snap_after[0].op(), Some("snapshot"));

    let resume_after = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s_limit",
        "reply": { "ok": true, "value": null }
    })));
    assert_eq!(resume_after[0].op(), Some("error"));
    assert_eq!(resume_after[0].header["kind"], "limit_exhausted");

    srv.handle_frame(&RawFrame::json(json!({
        "op": "stop_session",
        "session_id": "s_limit"
    })));
    assert!(!srv.has_session("s_limit"));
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

    let mut srv = HostServer::with_modules(
        make_default_server_config(),
        reg.clone(),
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
    let cfg = make_default_server_config();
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
    let mut srv = HostServer::new(make_default_server_config());

    // 1. Exec denied when `allow_exec == false`
    let exec_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    match cx.exec.run("echo hi", None).await {
        Ok(r) => println!("ok:{}", r.output),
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

    // 3. Recoverable memory limit retains session until stopped/restored.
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
    assert_eq!(m_res[0].header["kind"], "mem_exhausted");
    assert_eq!(m_res[0].header["recoverable"], true);
    assert!(srv.has_session("mem-sess"));
    srv.handle_frame(&RawFrame::json(json!({
        "op": "stop",
        "session_id": "mem-sess"
    })));
    assert!(!srv.has_session("mem-sess"));

    // 4. Corrupted snapshot rejected cleanly + brain HMAC signing roundtrip.
    let wait_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let s = cx.transcript.read().await?;
    println!("{}", s.len());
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
fn protocol_stream_interleaved_frame_during_module_get() {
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
    let cfg = make_default_server_config();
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
            let verdict = judge.ask(JsonValue::String(txt.clone()), vec![JudgeQuestion::noul(&format!("q{i}"), &format!("ok:{i}?"))], None).await?;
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
    let mut worker1 = HostServer::new(make_default_server_config());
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
        assert_eq!(cur.header["args"]["input"], format!("doc-{i}"));
        let reply = json!({
            "ok": true,
            "value": {
                "answers": {
                    format!("q{i}"): {
                        "id": format!("q{i}"),
                        "type": "noul",
                        "answer": i % 2 == 0,
                        "prob": 0.99,
                        "calibrated": true
                    }
                },
                "calibrated": true,
                "backend": "test",
                "cached": false,
                "latency_ms": 1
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
    assert_eq!(cur.header["args"]["input"], "doc-3");
    let snap_frames = worker1.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "w1-sess"
    })));
    assert_eq!(snap_frames.len(), 1);
    let snap = &snap_frames[0];
    assert_eq!(snap.op(), Some("snapshot"));
    assert_eq!(snap.header["version"], 3);

    // 2. Restore on an independent Worker 2 and resume the remaining 7 brain calls (3..10).
    let mut worker2 = HostServer::new(make_default_server_config());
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
        assert_eq!(w2_cur.header["args"]["input"], format!("doc-{i}"));
        let reply = json!({
            "ok": true,
            "value": {
                "answers": {
                    format!("q{i}"): {
                        "id": format!("q{i}"),
                        "type": "noul",
                        "answer": i % 2 == 0,
                        "prob": 0.99,
                        "calibrated": true
                    }
                },
                "calibrated": true,
                "backend": "test",
                "cached": false,
                "latency_ms": 1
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
    let mut worker3 = HostServer::new(make_default_server_config());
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
                "answers": {
                    format!("q{i}"): {
                        "id": format!("q{i}"),
                        "type": "noul",
                        "answer": i % 2 == 0,
                        "prob": 0.99,
                        "calibrated": true
                    }
                },
                "calibrated": true,
                "backend": "test",
                "cached": false,
                "latency_ms": 1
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

#[test]
fn host_server_ignores_unknown_grant_metadata_and_enforces_fs_across_restore() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::create_dir_all(work_dir.join("out")).unwrap();
    std::fs::create_dir_all(work_dir.join("ro_dir")).unwrap();
    std::fs::write(repo_dir.join("src/ok.rs"), "pub fn ok() {}").unwrap();
    std::fs::write(repo_dir.join("src/secret.txt"), "TOP_SECRET").unwrap();
    std::fs::write(work_dir.join("ro_dir/keep.txt"), "keep").unwrap();

    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let code = cx.repo.read_to_string("src/ok.rs").await?;
    assert!(matches!(
        cx.repo.read_to_string("src/secret.txt").await,
        Err(TineError::PermissionDenied(_))
    ));
    let _t = cx.clock.now().await?;
    let h = cx.agents.spawn(Task::new("pause-before-restore")).await?;
    let rep = cx.agents.wait(&h).await?;

    // After restore, grant.fs must still block ro_dir writes and allow `out` writes.
    assert!(matches!(
        cx.work.write("ro_dir/keep.txt", "pwn").await,
        Err(TineError::PermissionDenied(_))
    ));
    cx.work.write("out/after_restore.txt", &format!("{code}|{}", rep.summary())).await?;
    println!("restored_fs_ok:{}", cx.work.read_to_string("out/after_restore.txt").await?);
    Ok(())
}
"#;

    let grant_with_unknown = json!({
        "profile": "wot",
        "repo_dir": repo_dir,
        "work_dir": work_dir,
        "host_extra_tag": "v1",
        "opaque_host_bag": { "nested": [1, 2, true] },
        "fs": {
            "ro": ["src", "ro_dir"],
            "rw": ["out"],
            "deny": ["src/secret.txt"],
            "unknown_meta": 123
        }
    });

    let mut srv1 = HostServer::new(make_default_server_config());
    let hc = srv1.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "fs-meta-1",
        "source": source,
        "grant": grant_with_unknown,
        "limits": {}
    })));
    assert_eq!(hc[0].op(), Some("host_call"), "unexpected start resp: {hc:?}");
    assert_eq!(hc[0].header["method"], "spawn");

    let snap = srv1.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "fs-meta-1"
    })));
    assert_eq!(snap[0].op(), Some("snapshot"));

    let mut srv2 = HostServer::new(make_default_server_config());
    let restored = srv2.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "fs-meta-2",
            "source": source,
            "grant": grant_with_unknown,
            "limits": {},
            "clock_ms": snap[0].header["clock_ms"],
            "rng_state": snap[0].header["rng_state"],
            "replay_log": snap[0].header["replay_log"],
        }),
        snap[0].payload.clone(),
    ));
    assert_eq!(restored[0].op(), Some("host_call"));

    let r1 = srv2.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "fs-meta-2",
        "reply": { "ok": true, "value": { "id": "a1" } }
    })));
    assert_eq!(r1[0].op(), Some("host_call"));
    assert_eq!(r1[0].header["method"], "wait");

    let done = srv2.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "fs-meta-2",
        "reply": {
            "ok": true,
            "value": {
                "found": true,
                "summary": "done-after-restore",
                "text": "",
                "status": "ok",
                "ok": true,
                "data": null
            }
        }
    })));
    assert_eq!(done[0].op(), Some("done"), "unexpected done: {done:?}");
    assert_eq!(
        done[0].header["stdout"],
        "restored_fs_ok:pub fn ok() {}|done-after-restore\n"
    );
    assert_eq!(std::fs::read_to_string(work_dir.join("ro_dir/keep.txt")).unwrap(), "keep");

    // Invalid fs rule in grant.fs must fail cleanly with `grant_error`
    let bad_fs = srv2.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "fs-bad-rule",
        "source": source,
        "grant": {
            "repo_dir": repo_dir,
            "fs": { "deny": ["../escape"] }
        },
        "limits": {}
    })));
    assert_eq!(bad_fs[0].op(), Some("error"));
    assert_eq!(bad_fs[0].header["kind"], "grant_error");
}

#[test]
fn wire_check_emits_structured_diagnostic_span_severity_and_suggestion() {
    let mut srv = HostServer::new(make_default_server_config());
    let src = "use serde::Deserialize;\nuse tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }\n";
    let resp = srv.handle_frame(&RawFrame::json(json!({
        "op": "check",
        "id": "diag-span-1",
        "source": src
    })));
    assert_eq!(resp.len(), 1);
    assert_eq!(resp[0].op(), Some("checked"));
    assert_eq!(resp[0].header["ok"], false);
    let errs = resp[0].header["errors"].as_array().unwrap();
    assert!(!errs.is_empty());
    let err0 = &errs[0];
    assert_eq!(err0["severity"], "error");
    assert_eq!(err0["code"], "T0010");
    assert!(err0["message"].as_str().unwrap().contains("serde"));
    let span = &err0["span"];
    assert_eq!(span["start"], 4);
    assert_eq!(span["end"], 22);
    assert_eq!(span["start_line"], 1);
    assert_eq!(span["start_col"], 5);
    assert_eq!(span["end_line"], 1);
    assert_eq!(span["end_col"], 23);
    assert_eq!(err0["line"], 1);
    assert_eq!(err0["col"], 5);
    assert!(err0["snippet"].as_str().unwrap().contains("serde::Deserialize"));
    let sugg = err0["suggestion"].as_str().unwrap();
    assert!(sugg.contains("tine_std::json::{to_json, from_json"), "suggestion: {sugg}");
    assert_eq!(err0["help"], err0["suggestion"]);
}
