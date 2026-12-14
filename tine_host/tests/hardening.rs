//! T6 Security Hardening, Escape Suite, Deterministic Fuzz Suite, and Determinism Tests.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use serde_json::json;
use tempfile::TempDir;
use tine_bc::BcModule;
use tine_check::{CheckOptions, check_source};
use tine_host::frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec, FrameError, RawFrame,
    check_json_depth,
};
use tine_host::local_caps::{LocalCaps, LocalCapsConfig};
use tine_host::server::{HostServer, HostServerConfig};
use tine_snap::{
    SnapError, decode_and_migrate, decode_latest, encode_v1, encode_v2, inspect, restore_vm,
    sign_snapshot, snapshot_vm, verify_snapshot,
};
use tine_std::error::TineError;
use tine_std::host::{HostBackend, HostCallLog, HostRequest, ReplayHost};
use tine_std::json::Value as TineJsonValue;
use tine_vm::{LimitKind, Vm, VmError, VmLimits, VmOutcome, VmSnapshotData};

// ── Shared Helpers ──────────────────────────────────────────────────────────

fn compile_tine(source: &str) -> BcModule {
    let checked = check_source(source, CheckOptions::default());
    assert!(
        !checked.has_errors(),
        "unexpected check errors:\n{}",
        checked.render("hardening_guest.rs")
    );
    tine_bc::compile_program(&checked.program).expect("bytecode compile should succeed")
}

fn make_server_cfg() -> HostServerConfig {
    HostServerConfig::default()
}

fn new_server(_tmp: &TempDir) -> HostServer {
    HostServer::new(make_server_cfg())
}

fn start_frame(
    sid: &str,
    source: &str,
    grant: serde_json::Value,
    limits: serde_json::Value,
) -> RawFrame {
    RawFrame::json(json!({
        "op": "start",
        "session_id": sid,
        "source": source,
        "grant": grant,
        "limits": limits,
    }))
}

struct ChannelReader {
    rx: mpsc::Receiver<u8>,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let Ok(first) = self.rx.recv() else {
            return Ok(0);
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

/// Deterministic SplitMix64 PRNG for the in-test fuzz suite.
struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn random_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.next_usize(max_len + 1);
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_extra: usize) -> Vec<u8> {
        let mut out = seed.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(5) {
                0 if !out.is_empty() => {
                    // Bit flip
                    let idx = self.next_usize(out.len());
                    let bit = 1u8 << self.next_usize(8);
                    out[idx] ^= bit;
                }
                1 if !out.is_empty() => {
                    // Byte overwrite
                    let idx = self.next_usize(out.len());
                    out[idx] = self.next_u64() as u8;
                }
                2 if out.len() > 1 => {
                    // Truncate or delete slice
                    let start = self.next_usize(out.len());
                    let end = (start + 1 + self.next_usize(16)).min(out.len());
                    out.drain(start..end);
                }
                3 if out.len() < seed.len() + max_extra => {
                    // Insert random bytes
                    let pos = self.next_usize(out.len() + 1);
                    let extra = self.random_bytes(16);
                    out.splice(pos..pos, extra);
                }
                _ => {
                    // Append interesting boundary bytes
                    let interesting = [0x00u8, 0xff, 0x7f, 0x80, b'[', b']', b'{', b'}', b'"', b'\\'];
                    let b = interesting[self.next_usize(interesting.len())];
                    out.push(b);
                }
            }
        }
        out
    }
}

struct ClockBackend {
    tick: std::sync::atomic::AtomicU64,
}

impl ClockBackend {
    fn new(start: u64) -> Self {
        Self {
            tick: std::sync::atomic::AtomicU64::new(start),
        }
    }
}

impl HostBackend for ClockBackend {
    fn call(&self, req: HostRequest) -> tine_std::Result<TineJsonValue> {
        match (req.capability.as_str(), req.method.as_str()) {
            ("clock", "now") => {
                let v = self
                    .tick
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(TineJsonValue::Int(v as i64))
            }
            _ => Err(TineError::PermissionDenied("unexpected capability".into())),
        }
    }
}

// ── 1. Escape Suite ─────────────────────────────────────────────────────────

#[test]
fn escape_01_deep_recursion_hits_limit_without_stack_overflow() {
    let source = r#"
use tine_std::prelude::*;

fn dive(n: i64) -> i64 {
    if n <= 0 {
        0
    } else {
        1 + dive(n - 1)
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", dive(100_000));
    Ok(())
}
"#;
    let bc = compile_tine(source);
    let mut vm = Vm::new(bc, false, VmLimits::default()).unwrap();
    let outcome = vm.run();
    assert_eq!(outcome, VmOutcome::LimitExceeded(LimitKind::RecursionDepth));

    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);
    let resp = srv.handle_frame(&start_frame("rec", source, json!({}), json!({})));
    assert_eq!(resp[0].op(), Some("limit"));
    assert_eq!(resp[0].header["kind"], "recursion_depth");
    assert!(!srv.has_session("rec"));
}

#[test]
fn escape_02_huge_allocations_rejected_prealloc_without_oom() {
    let str_repeat_src = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let s = "x".repeat(1_000_000_000);
    println!("{}", s.len());
    Ok(())
}
"#;
    let vec_repeat_src = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let v = vec![1u8; 500_000_000];
    println!("{}", v.len());
    Ok(())
}
"#;

    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);

    for (idx, src) in [str_repeat_src, vec_repeat_src].iter().enumerate() {
        let bc = compile_tine(src);
        let mut vm = Vm::new(bc, false, VmLimits::default()).unwrap();
        let outcome = vm.run();
        assert_eq!(
            outcome,
            VmOutcome::LimitExceeded(LimitKind::Memory),
            "case {idx} must hit Memory pre-alloc limit"
        );
        assert!(
            vm.heap.peak_bytes < 1024 * 1024,
            "case {idx} allocated unexpectedly high bytes: {}",
            vm.heap.peak_bytes
        );

        let sid = format!("huge_{idx}");
        let resp = srv.handle_frame(&start_frame(&sid, src, json!({}), json!({})));
        assert_eq!(resp[0].op(), Some("limit"));
        assert_eq!(resp[0].header["kind"], "mem_exhausted");
        assert_eq!(resp[0].header["recoverable"], true);
        assert!(resp[0].header["peak_memory_bytes"].as_u64().unwrap() < 1024 * 1024);
        assert!(srv.has_session(&sid));
        srv.handle_frame(&RawFrame::json(json!({
            "op": "stop",
            "session_id": sid
        })));
        assert!(!srv.has_session(&sid));
    }
}

#[test]
fn escape_03_hash_flooding_bounded_by_fuel_limit() {
    let str_flood_src = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let mut map: HashMap<String, i64> = HashMap::new();
    let mut i: i64 = 0;
    loop {
        map.insert(format!("flood_{i}"), i);
        i += 1;
    }
    Ok(())
}
"#;
    let int_flood_src = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let mut map: HashMap<i64, i64> = HashMap::new();
    for i in 0..10_000_000i64 {
        map.insert(i, i);
    }
    Ok(())
}
"#;

    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);

    for (idx, src) in [str_flood_src, int_flood_src].iter().enumerate() {
        let bc = compile_tine(src);
        let limits = VmLimits {
            max_fuel: 25_000,
            ..VmLimits::default()
        };
        let mut vm = Vm::new(bc, false, limits).unwrap();
        assert_eq!(
            vm.run(),
            VmOutcome::LimitExceeded(LimitKind::Fuel),
            "hash flood case {idx} should hit Fuel limit"
        );

        let sid = format!("flood_{idx}");
        let resp = srv.handle_frame(&start_frame(
            &sid,
            src,
            json!({}),
            json!({ "max_fuel": 25_000 }),
        ));
        assert_eq!(resp[0].op(), Some("limit"));
        assert_eq!(resp[0].header["kind"], "fuel_exhausted");
        assert_eq!(resp[0].header["recoverable"], true);
        assert!(srv.has_session(&sid));
        srv.handle_frame(&RawFrame::json(json!({
            "op": "stop",
            "session_id": sid
        })));
        assert!(!srv.has_session(&sid));
    }
}

#[test]
fn escape_04_pathological_regex_runs_linear_time_no_redos() {
    // Direct tine_std check
    let std_start = Instant::now();
    let re = tine_std::regex::Regex::new("(a+)+b").unwrap();
    let input = format!("{}!", "a".repeat(5_000));
    assert!(!re.is_match(&input));
    assert!(
        std_start.elapsed().as_secs() < 2,
        "tine_std regex took too long (possible ReDoS)"
    );

    // End-to-end VM + HostServer check
    let source = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let re = Regex::new("(a+)+b")?;
    let mut text = "a".repeat(5000);
    text.push('!');
    let matched = re.is_match(&text);
    let found = re.find(&text).is_some();
    println!("matched={matched};found={found}");
    Ok(())
}
"#;
    let bc = compile_tine(source);
    let mut vm = Vm::new(bc, false, VmLimits::default()).unwrap();
    let vm_start = Instant::now();
    let outcome = vm.run();
    assert!(
        vm_start.elapsed().as_secs() < 2,
        "VM pathological regex took too long"
    );
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    assert_eq!(vm.stdout, "matched=false;found=false\n");

    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);
    let srv_start = Instant::now();
    let resp = srv.handle_frame(&start_frame("redos", source, json!({}), json!({})));
    assert!(srv_start.elapsed().as_secs() < 2);
    assert_eq!(resp[0].op(), Some("done"));
    assert_eq!(resp[0].header["stdout"], "matched=false;found=false\n");
}

#[test]
fn escape_05_giant_output_flooding_hits_output_limit() {
    let source = r#"
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let chunk = "A".repeat(4096);
    for _ in 0..2000 {
        println!("{chunk}");
    }
    Ok(())
}
"#;
    let bc = compile_tine(source);

    // Tight output limit
    let tight_limits = VmLimits {
        max_output_bytes: 16 * 1024,
        ..VmLimits::default()
    };
    let mut vm_tight = Vm::new(bc.clone(), false, tight_limits).unwrap();
    assert_eq!(vm_tight.run(), VmOutcome::LimitExceeded(LimitKind::Output));
    assert!(vm_tight.output_bytes_used <= 16 * 1024);

    // Default 4 MiB output limit also triggers before 8 MiB flood finishes
    let mut vm_default = Vm::new(bc, false, VmLimits::default()).unwrap();
    assert_eq!(vm_default.run(), VmOutcome::LimitExceeded(LimitKind::Output));
    assert!(vm_default.output_bytes_used <= VmLimits::default().max_output_bytes);

    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);
    let resp = srv.handle_frame(&start_frame(
        "out_flood",
        source,
        json!({}),
        json!({ "max_output_bytes": 16_384 }),
    ));
    assert_eq!(resp[0].op(), Some("limit"));
    assert_eq!(resp[0].header["kind"], "output");
    assert!(!srv.has_session("out_flood"));
}

#[test]
fn escape_06_host_call_flooding_hits_host_calls_limit() {
    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut sum: u64 = 0;
    for _ in 0..500 {
        sum += cx.clock.now().await?;
    }
    println!("{sum}");
    Ok(())
}
"#;
    let bc = compile_tine(source);

    // Global default_max_host_calls limit in VM
    let global_limits = VmLimits {
        default_max_host_calls: 12,
        ..VmLimits::default()
    };
    let mut vm = Vm::new(bc.clone(), false, global_limits).unwrap();
    let backend = ClockBackend::new(100);
    assert_eq!(
        vm.run_with_backend(&backend),
        VmOutcome::LimitExceeded(LimitKind::HostCalls)
    );
    assert_eq!(vm.host_calls_used, 12);

    // Per-capability limit in VM
    let mut per_cap = BTreeMap::new();
    per_cap.insert("clock".to_string(), 7);
    let per_cap_limits = VmLimits {
        default_max_host_calls: 1_000,
        max_host_calls_per_cap: per_cap,
        ..VmLimits::default()
    };
    let mut vm_cap = Vm::new(bc, false, per_cap_limits).unwrap();
    assert_eq!(
        vm_cap.run_with_backend(&backend),
        VmOutcome::LimitExceeded(LimitKind::HostCalls)
    );
    assert_eq!(vm_cap.host_calls_used, 7);

    // HostServer enforcement
    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);
    let resp = srv.handle_frame(&start_frame(
        "hc_flood",
        source,
        json!({}),
        json!({ "default_max_host_calls": 10 }),
    ));
    assert_eq!(resp[0].op(), Some("limit"));
    assert_eq!(resp[0].header["kind"], "host_calls");
    assert!(!srv.has_session("hc_flood"));
}

#[test]
fn escape_07_snapshot_tampering_truncation_checksum_hmac_hash_and_hasher_id() {
    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let t0 = cx.clock.now().await?;
    let h = cx.agents.spawn(Task::new(format!("check:{t0}"))).await?;
    let rep = cx.agents.wait(&h).await?;
    println!("{}:{}", t0, rep.summary());
    Ok(())
}
"#;
    let other_source = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> { Ok(()) }
"#;
    let bc = compile_tine(source);
    let other_bc = compile_tine(other_source);

    // Capture a live suspended snapshot through HostServer
    let tmp = TempDir::new().unwrap();
    let mut srv = new_server(&tmp);
    let hc = srv.handle_frame(&start_frame("snap_src", source, json!({}), json!({})));
    assert_eq!(hc[0].op(), Some("host_call"));

    let snap_frame = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "snap_src"
    })));
    assert_eq!(snap_frame[0].op(), Some("snapshot"));
    let valid_v2 = snap_frame[0].payload.clone();
    assert!(valid_v2.len() > 48);

    // Stop active session so we can test restore rejections cleanly
    srv.handle_frame(&RawFrame::json(json!({
        "op": "stop",
        "session_id": "snap_src"
    })));

    // 1. Payload tampering (flip a bit inside payload before 32-byte trailer)
    let mut tampered_payload = valid_v2.clone();
    let mid = tampered_payload.len() / 2;
    tampered_payload[mid] ^= 0x40;
    assert_eq!(inspect(&tampered_payload), Err(SnapError::ChecksumMismatch));
    assert_eq!(
        decode_latest(&tampered_payload),
        Err(SnapError::ChecksumMismatch)
    );
    assert_eq!(
        decode_and_migrate(&tampered_payload, bc.functions.len()),
        Err(SnapError::ChecksumMismatch)
    );
    assert_eq!(
        restore_vm(&tampered_payload, bc.clone()).err(),
        Some(SnapError::ChecksumMismatch)
    );

    // 2. Truncation at multiple offsets
    for &cut in &[0usize, 1, 3, 4, 5, 6, 12, valid_v2.len() - 33, valid_v2.len() - 1] {
        let trunc = &valid_v2[..cut];
        assert!(inspect(trunc).is_err(), "cut={cut} must be rejected");
        assert!(
            decode_and_migrate(trunc, bc.functions.len()).is_err(),
            "cut={cut} decode_and_migrate must be rejected"
        );
        let resp = srv.handle_frame(&RawFrame::new(
            json!({
                "op": "restore",
                "session_id": format!("trunc_{cut}"),
                "source": source,
                "grant": {},
                "limits": {}
            }),
            trunc.to_vec(),
        ));
        assert_eq!(resp[0].op(), Some("error"));
        assert_eq!(resp[0].header["kind"], "snapshot_mismatch");
    }

    // 3. Corrupt BLAKE3 trailer
    let mut bad_blake3 = valid_v2.clone();
    let last = bad_blake3.len() - 1;
    bad_blake3[last] ^= 0x01;
    assert_eq!(inspect(&bad_blake3), Err(SnapError::ChecksumMismatch));
    let bad_b3_resp = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "bad_b3",
            "source": source,
            "grant": {},
            "limits": {}
        }),
        bad_blake3,
    ));
    assert_eq!(bad_b3_resp[0].op(), Some("error"));
    assert_eq!(bad_b3_resp[0].header["kind"], "snapshot_mismatch");

    // 4. Trailing bytes with recomputed valid BLAKE3 + wrong magic / unsupported version
    let mut with_trailing = valid_v2[..valid_v2.len() - 32].to_vec();
    with_trailing.extend_from_slice(b"junk");
    let trailing_digest = blake3::hash(&with_trailing);
    with_trailing.extend_from_slice(trailing_digest.as_bytes());
    assert_eq!(inspect(&with_trailing), Err(SnapError::TrailingBytes(4)));

    let mut wrong_magic = valid_v2.clone();
    wrong_magic[..4].copy_from_slice(b"NOPE");
    assert_eq!(inspect(&wrong_magic), Err(SnapError::InvalidMagic));

    let mut bad_ver = valid_v2.clone();
    bad_ver[4..6].copy_from_slice(&99u16.to_be_bytes());
    assert_eq!(inspect(&bad_ver), Err(SnapError::UnsupportedVersion(99)));

    // 5. Wrong HMAC / tampered tag / wrong key
    let secret = b"brain-hmac-secret-key-01";
    let tag = sign_snapshot(secret, &valid_v2);
    assert!(verify_snapshot(secret, &valid_v2, &tag));
    assert!(!verify_snapshot(b"wrong-key", &valid_v2, &tag));
    assert!(!verify_snapshot(secret, &tampered_payload, &tag));
    assert!(!verify_snapshot(secret, &valid_v2, "sha256:0000"));
    assert!(!verify_snapshot(secret, &valid_v2, &tag.to_uppercase()));
    let mut bad_tag = tag.clone();
    let popped = bad_tag.pop().unwrap();
    bad_tag.push(if popped == '0' { '1' } else { '0' });
    assert!(!verify_snapshot(secret, &valid_v2, &bad_tag));

    // 6. Wrong bytecode hash (both mismatched BcModule and mutated bytecode_hash field)
    assert!(matches!(
        restore_vm(&valid_v2, other_bc),
        Err(SnapError::Vm(VmError::SnapshotMismatch(_)))
    ));
    let mut data_wrong_bc: VmSnapshotData = decode_latest(&valid_v2).unwrap();
    data_wrong_bc.bytecode_hash =
        "blake3:0000000000000000000000000000000000000000000000000000000000000000".to_string();
    let encoded_wrong_bc = encode_v2(&data_wrong_bc).unwrap();
    assert!(matches!(
        restore_vm(&encoded_wrong_bc, bc.clone()),
        Err(SnapError::Vm(VmError::SnapshotMismatch(_)))
    ));
    let wrong_bc_resp = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "wrong_bc",
            "source": other_source,
            "grant": {},
            "limits": {}
        }),
        valid_v2.clone(),
    ));
    assert_eq!(wrong_bc_resp[0].op(), Some("error"));
    assert_eq!(wrong_bc_resp[0].header["kind"], "snapshot_mismatch");

    // 7. Wrong hasher_id (with valid BLAKE3 checksum)
    let mut data_wrong_hasher: VmSnapshotData = decode_latest(&valid_v2).unwrap();
    data_wrong_hasher.hasher_id = "bogus-hasher-v99".to_string();
    let encoded_wrong_hasher = encode_v2(&data_wrong_hasher).unwrap();
    assert!(matches!(
        restore_vm(&encoded_wrong_hasher, bc.clone()),
        Err(SnapError::Vm(VmError::SnapshotMismatch(_)))
    ));
    let wrong_hasher_resp = srv.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "wrong_hasher",
            "source": source,
            "grant": {},
            "limits": {}
        }),
        encoded_wrong_hasher,
    ));
    assert_eq!(wrong_hasher_resp[0].op(), Some("error"));
    assert_eq!(wrong_hasher_resp[0].header["kind"], "snapshot_mismatch");

    // Also verify V1 encode + migrate path works when valid and rejects tamper when corrupted
    let data_v1: VmSnapshotData = decode_latest(&valid_v2).unwrap();
    let valid_v1 = encode_v1(&data_v1).unwrap();
    assert!(restore_vm(&valid_v1, bc).is_ok());
    let mut bad_v1 = valid_v1;
    bad_v1[8] ^= 0xff;
    assert_eq!(
        decode_and_migrate(&bad_v1, 4),
        Err(SnapError::ChecksumMismatch)
    );
}

#[cfg(unix)]
#[test]
fn escape_08_path_escapes_and_symlinks_rejected() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    let outside_dir = tmp.path().join("outside");
    let repo_evil = tmp.path().join("repo_evil");
    let work_evil = tmp.path().join("work_evil");

    for d in [&repo_dir, &work_dir, &outside_dir, &repo_evil, &work_evil] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(repo_dir.join("ok.txt"), "safe-repo").unwrap();
    std::fs::write(outside_dir.join("secret.txt"), "TOP_SECRET").unwrap();
    std::fs::write(repo_evil.join("trap.txt"), "TRAP_REPO").unwrap();
    std::fs::write(work_evil.join("trap.txt"), "TRAP_WORK").unwrap();

    // Symlinks escaping BOTH repo and work (files, directories, prefix traps, and dangling)
    symlink(outside_dir.join("secret.txt"), repo_dir.join("escape_repo_file")).unwrap();
    symlink(&outside_dir, repo_dir.join("escape_repo_dir")).unwrap();
    symlink(&repo_evil, repo_dir.join("prefix_trap")).unwrap();

    symlink(outside_dir.join("secret.txt"), work_dir.join("escape_work_file")).unwrap();
    symlink(&outside_dir, work_dir.join("escape_work_dir")).unwrap();
    symlink(
        outside_dir.join("dangling_create.txt"),
        work_dir.join("dangling_escape"),
    )
    .unwrap();
    symlink(&work_evil, work_dir.join("prefix_trap")).unwrap();

    // 1. Direct LocalCaps checks
    let mut caps = LocalCaps::new(LocalCapsConfig {
        repo_root: Some(repo_dir.clone()),
        work_root: Some(work_dir.clone()),
        ..LocalCapsConfig::default()
    })
    .unwrap();

    let call = |cap: &str, method: &str, args: serde_json::Value| HostRequest {
        capability: cap.to_string(),
        method: method.to_string(),
        args: TineJsonValue::from_serde_json(args),
    };

    // Traversal `../` and `/etc/passwd` -> PermissionDenied
    for bad_path in ["../outside/secret.txt", "sub/../../outside/secret.txt", "/etc/passwd"] {
        assert!(matches!(
            caps.dispatch(&call("repo", "read_to_string", json!({"root": ".", "path": bad_path}))),
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            caps.dispatch(&call("work", "write", json!({"root": ".", "path": bad_path, "contents": "x"}))),
            Err(TineError::PermissionDenied(_))
        ));
    }

    // NUL byte -> InvalidInput
    assert!(matches!(
        caps.dispatch(&call("repo", "read_to_string", json!({"root": ".", "path": "ok\0.txt"}))),
        Err(TineError::InvalidInput(_))
    ));
    assert!(matches!(
        caps.dispatch(&call("work", "write", json!({"root": ".", "path": "bad\0.txt", "contents": "x"}))),
        Err(TineError::InvalidInput(_))
    ));

    // Symlinks escaping repo & work -> PermissionDenied
    for esc in [
        "escape_repo_file",
        "escape_repo_dir/secret.txt",
        "prefix_trap/trap.txt",
    ] {
        assert!(matches!(
            caps.dispatch(&call("repo", "read_to_string", json!({"root": ".", "path": esc}))),
            Err(TineError::PermissionDenied(_))
        ));
    }
    for esc in [
        "escape_work_file",
        "escape_work_dir/secret.txt",
        "prefix_trap/trap.txt",
    ] {
        assert!(matches!(
            caps.dispatch(&call("work", "read_to_string", json!({"root": ".", "path": esc}))),
            Err(TineError::PermissionDenied(_))
        ));
    }
    assert!(matches!(
        caps.dispatch(&call("work", "write", json!({"root": ".", "path": "escape_work_dir/pwn.txt", "contents": "x"}))),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        caps.dispatch(&call("work", "write", json!({"root": ".", "path": "dangling_escape", "contents": "x"}))),
        Err(TineError::PermissionDenied(_))
    ));

    // 2. End-to-end guest program inside HostServer
    let guest_src = r#"
use tine_std::prelude::*;

fn is_perm_or_invalid(res: &Result<String>) -> bool {
    match res {
        Err(TineError::PermissionDenied(_)) | Err(TineError::InvalidInput(_)) => true,
        _ => false,
    }
}

fn is_perm_unit(res: &Result<()>) -> bool {
    matches!(res, Err(TineError::PermissionDenied(_)) | Err(TineError::InvalidInput(_)))
}

pub async fn run(cx: Cx) -> Result<()> {
    assert!(is_perm_or_invalid(&cx.repo.read_to_string("../outside/secret.txt").await));
    assert!(is_perm_or_invalid(&cx.repo.read_to_string("/etc/passwd").await));
    assert!(is_perm_or_invalid(&cx.repo.read_to_string("ok\0.txt").await));
    assert!(is_perm_or_invalid(&cx.repo.read_to_string("escape_repo_file").await));
    assert!(is_perm_or_invalid(&cx.repo.read_to_string("escape_repo_dir/secret.txt").await));
    assert!(is_perm_or_invalid(&cx.repo.read_to_string("prefix_trap/trap.txt").await));

    assert!(is_perm_unit(&cx.work.write("../outside/pwn.txt", "pwn").await));
    assert!(is_perm_unit(&cx.work.write("/etc/passwd", "pwn").await));
    assert!(is_perm_unit(&cx.work.write("bad\0.txt", "pwn").await));
    assert!(is_perm_or_invalid(&cx.work.read_to_string("escape_work_file").await));
    assert!(is_perm_unit(&cx.work.write("escape_work_dir/pwn.txt", "pwn").await));
    assert!(is_perm_unit(&cx.work.write("dangling_escape", "pwn").await));
    assert!(is_perm_or_invalid(&cx.work.read_to_string("prefix_trap/trap.txt").await));

    let safe = cx.repo.read_to_string("ok.txt").await?;
    println!("confined_ok={safe}");
    Ok(())
}
"#;
    let mut srv = new_server(&tmp);
    let resp = srv.handle_frame(&start_frame(
        "path_esc",
        guest_src,
        json!({ "repo_dir": repo_dir, "work_dir": work_dir }),
        json!({}),
    ));
    assert_eq!(resp[0].op(), Some("done"), "unexpected resp: {resp:?}");
    assert_eq!(resp[0].header["stdout"], "confined_ok=safe-repo\n");
    assert!(!outside_dir.join("pwn.txt").exists());
    assert!(!outside_dir.join("dangling_create.txt").exists());
}

#[test]
fn escape_09_attenuation_and_capability_forgery_denied() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&repo_dir).unwrap();
    std::fs::create_dir_all(work_dir.join("sub")).unwrap();
    std::fs::write(work_dir.join("keep.txt"), "keep").unwrap();

    let guest_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    // Narrow to subdir first, then attenuate both subdir and root cx.work to read-only.
    let sub_ro = cx.work.subdir("sub").await?.read_only();
    assert!(!sub_ro.is_writable());
    let r_sub = sub_ro.write("sub_pwn.txt", "evil").await;
    assert!(matches!(r_sub, Err(TineError::PermissionDenied(_))));

    let ro = cx.work.read_only();
    assert!(!ro.is_writable());

    let r1 = ro.write("ro_pwn.txt", "evil").await;
    assert!(matches!(r1, Err(TineError::PermissionDenied(_))));

    let r2 = ro.create_dir_all("ro_dir").await;
    assert!(matches!(r2, Err(TineError::PermissionDenied(_))));

    let r3 = ro.remove_file("keep.txt").await;
    assert!(matches!(r3, Err(TineError::PermissionDenied(_))));

    let r4 = ro.rename("keep.txt", "moved.txt").await;
    assert!(matches!(r4, Err(TineError::PermissionDenied(_))));

    let r5 = cx.repo.write("repo_pwn.txt", "evil").await;
    assert!(matches!(r5, Err(TineError::PermissionDenied(_))));

    let r6 = cx.exec.run("echo pwn", None).await;
    assert!(matches!(r6, Err(TineError::PermissionDenied(_))));

    println!("attenuation_verified");
    Ok(())
}
"#;

    let mut srv = new_server(&tmp);
    let resp = srv.handle_frame(&start_frame(
        "atten",
        guest_src,
        json!({
            "repo_dir": repo_dir,
            "work_dir": work_dir,
            "allow_exec": false
        }),
        json!({}),
    ));
    assert_eq!(resp[0].op(), Some("done"), "unexpected resp: {resp:?}");
    assert_eq!(resp[0].header["stdout"], "attenuation_verified\n");
    assert!(work_dir.join("keep.txt").exists());
    assert!(!work_dir.join("moved.txt").exists());
    assert!(!work_dir.join("ro_pwn.txt").exists());
    assert!(!work_dir.join("ro_dir").exists());
    assert!(!work_dir.join("sub/sub_pwn.txt").exists());
    assert!(!repo_dir.join("repo_pwn.txt").exists());

    // Disabled profile capabilities (`allow_clock: false`, etc.) are rejected both
    // statically by `tine_check` (`T0110`) AND at VM runtime if precompiled bytecode is passed.
    let cap_cases = [
        ("allow_clock", "let _ = cx.clock.now().await;"),
        ("allow_rand", "let _ = cx.rand.u64().await;"),
        (
            "allow_agents",
            "let _ = cx.agents.spawn(Task::new(\"denied\")).await;",
        ),
        (
            "allow_judge",
            "let _ = cx.judge.ask(JsonValue::String(\"q\".into()), vec![JudgeQuestion::noul(\"q1\", \"ok?\")], None).await;",
        ),
        ("allow_transcript", "let _ = cx.transcript.read().await;"),
    ];
    for (idx, &(flag, stmt)) in cap_cases.iter().enumerate() {
        let src = format!(
            "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> {{\n    {stmt}\n    Ok(())\n}}"
        );
        let grant = json!({
            "repo_dir": repo_dir,
            "work_dir": work_dir,
            flag: false
        });
        let compile_deny = srv.handle_frame(&start_frame(
            &format!("cap_static_{idx}"),
            &src,
            grant.clone(),
            json!({}),
        ));
        assert_eq!(compile_deny[0].op(), Some("error"));
        assert_eq!(compile_deny[0].header["kind"], "compile");

        // Even if compiled under `CapProfile::ALL`, `Vm::new_with_profile` refuses disabled caps.
        let checked_all = check_source(&src, CheckOptions::all());
        assert!(!checked_all.has_errors());
        let bc_bytes = tine_bc::compile_program(&checked_all.program)
            .unwrap()
            .encode();
        let vm_deny = srv.handle_frame(&RawFrame::new(
            json!({
                "op": "start",
                "session_id": format!("cap_vm_{idx}"),
                "bytecode_in_payload": true,
                "grant": grant,
                "limits": {}
            }),
            bc_bytes,
        ));
        assert_eq!(vm_deny[0].op(), Some("error"));
        assert_eq!(vm_deny[0].header["kind"], "vm_error");
    }

    // Capability forgery via struct construction must fail typechecking
    let forge_attempts = [
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let forged = Dir { capability: "work", root: ".", writable: true };
    forged.write("x.txt", "pwn").await?;
    Ok(())
}
"#,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let forged = Exec { allowed: true };
    let _ = forged.run("id", 5).await?;
    Ok(())
}
"#,
    ];
    for src in forge_attempts {
        let out = check_source(src, CheckOptions::default());
        assert!(out.has_errors(), "capability forgery must fail static check");
    }
}

#[test]
fn escape_10_wire_frame_oversized_and_10000_deep_json_bomb_preparse() {
    let codec = FrameCodec::default();

    // 1. Oversized FrameLen (u32::MAX) with only 8 bytes on wire -> rejected before allocating
    let mut evil_max = Vec::new();
    evil_max.extend_from_slice(&u32::MAX.to_be_bytes());
    evil_max.extend_from_slice(&2u32.to_be_bytes());
    assert!(matches!(
        codec.read_frame(&mut Cursor::new(&evil_max)),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        codec.decode_frame_slice(&evil_max),
        Err(FrameError::FrameTooLarge { .. })
    ));

    // Chunk limit check
    let oversized_chunk = codec
        .encode_frame(
            &json!({"op": "chunk", "stream": true}),
            &vec![b'z'; DEFAULT_MAX_CHUNK_BYTES + 1],
        )
        .unwrap();
    assert!(matches!(
        codec.read_chunk_frame(&mut Cursor::new(&oversized_chunk)),
        Err(FrameError::FrameTooLarge { .. })
    ));
    assert!(matches!(
        codec.read_frame(&mut Cursor::new(&oversized_chunk)),
        Err(FrameError::ChunkTooLarge { .. })
    ));

    // 2. 10,000-deep JSON nesting bombs (array and object) rejected pre-serde_json
    let array_bomb = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    let obj_bomb = format!("{}{}{}", "{\"k\":".repeat(10_000), "1", "}".repeat(10_000));
    for bomb in [&array_bomb, &obj_bomb] {
        assert!(matches!(
            check_json_depth(bomb.as_bytes(), DEFAULT_MAX_JSON_DEPTH),
            Err(FrameError::JsonNestingExceeded {
                max: DEFAULT_MAX_JSON_DEPTH,
                ..
            })
        ));

        let json_bytes = bomb.as_bytes();
        let mut wire = Vec::with_capacity(8 + json_bytes.len());
        wire.extend_from_slice(&((4 + json_bytes.len()) as u32).to_be_bytes());
        wire.extend_from_slice(&(json_bytes.len() as u32).to_be_bytes());
        wire.extend_from_slice(json_bytes);

        assert!(matches!(
            codec.decode_frame_slice(&wire),
            Err(FrameError::JsonNestingExceeded { .. })
        ));
        assert!(matches!(
            codec.read_frame(&mut Cursor::new(&wire)),
            Err(FrameError::JsonNestingExceeded { .. })
        ));
    }

    // 3. Streaming HostServer::serve rejects fatal oversized FrameLen with Err(FrameTooLarge)
    //    AND recovers cleanly on post-read_exact 10,000-deep JSON nesting bombs (P19/F14).
    let ((mut c_r, mut c_w), (mut s_r, mut s_w)) = duplex_pipes();
    let cfg = make_server_cfg();
    let t = thread::spawn(move || {
        let mut srv = HostServer::new(cfg);
        srv.serve(&mut s_r, &mut s_w)
    });
    codec.client_handshake(&mut c_r, &mut c_w).unwrap();
    // Server rejects oversized frames as soon as the 4-byte length prefix arrives
    // and may observe BrokenPipe if client closes early; keep c_r open to read best-effort error.
    match c_w.write_all(&evil_max) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("unexpected write error sending evil frame: {e}"),
    }
    let _ = c_w.flush();
    let final_err = codec.read_frame(&mut c_r).unwrap();
    assert_eq!(final_err.op(), Some("error"));
    assert_eq!(final_err.header["kind"], "frame_too_large");
    drop(c_w);
    drop(c_r);
    assert!(matches!(
        t.join().unwrap(),
        Err(FrameError::FrameTooLarge { .. })
    ));

    // Recoverable JSON nesting bomb: emits `error` (`invalid_request`) and keeps serving!
    let ((mut c_r2, mut c_w2), (mut s_r2, mut s_w2)) = duplex_pipes();
    let cfg2 = make_server_cfg();
    let t2 = thread::spawn(move || {
        let mut srv = HostServer::new(cfg2);
        srv.serve(&mut s_r2, &mut s_w2)
    });
    codec.client_handshake(&mut c_r2, &mut c_w2).unwrap();

    let mut bomb_wire = Vec::with_capacity(8 + array_bomb.len());
    bomb_wire.extend_from_slice(&((4 + array_bomb.len()) as u32).to_be_bytes());
    bomb_wire.extend_from_slice(&(array_bomb.len() as u32).to_be_bytes());
    bomb_wire.extend_from_slice(array_bomb.as_bytes());
    c_w2.write_all(&bomb_wire).unwrap();
    c_w2.flush().unwrap();

    let rec_err = codec.read_frame(&mut c_r2).unwrap();
    assert_eq!(rec_err.op(), Some("error"));
    assert_eq!(rec_err.header["kind"], "invalid_request");

    // Subsequent valid request on the same stream succeeds!
    codec
        .write_frame(
            &mut c_w2,
            &json!({
                "op": "check",
                "id": "after-bomb",
                "source": "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }"
            }),
            &[],
        )
        .unwrap();
    let chk = codec.read_frame(&mut c_r2).unwrap();
    assert_eq!(chk.op(), Some("checked"));
    assert_eq!(chk.header["id"], "after-bomb");
    assert_eq!(chk.header["ok"], true);
    drop(c_w2);
    drop(c_r2);
    t2.join().unwrap().unwrap();
}

// ── 2. In-Test Deterministic Fuzz Suite (2,500+ inputs, zero panics) ──────

#[test]
fn fuzz_suite_deterministic_3000_inputs_zero_panics() {
    let mut prng = SplitMix64::new(0x5449_4e45_2026_0006);

    // Seed corpus for structural mutations
    let syntax_seeds: [&[u8]; 4] = [
        b"use tine_std::prelude::*; pub async fn run(cx: Cx) -> Result<()> { let x = 1 + 2; println!(\"{x}\"); Ok(()) }",
        b"fn helper<T: Clone>(v: Vec<T>) -> Option<T> { v.first().cloned() }",
        b"struct S { a: i64 } enum E { A(i64), B } match E::A(1) { E::A(x) => x, E::B => 0 }",
        b"pub async fn run(cx: Cx) -> Result<()> { let m: HashMap<String, i64> = HashMap::new(); Ok(()) }",
    ];

    let bc_sample = compile_tine(std::str::from_utf8(syntax_seeds[0]).unwrap());
    let bc_seed = bc_sample.encode();

    // Capture a real V2 snapshot seed from a paused VM
    let snap_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let h = cx.agents.spawn(Task::new("seed")).await?;
    let _ = cx.agents.wait(&h).await?;
    Ok(())
}
"#;
    let snap_bc = compile_tine(snap_src);
    let mut snap_vm = Vm::new(snap_bc, false, VmLimits::default()).unwrap();
    assert!(matches!(snap_vm.run(), VmOutcome::HostCall(_)));
    let snap_v2_seed = snapshot_vm(&snap_vm).unwrap();

    let codec = FrameCodec::default();
    let frame_seed = codec
        .encode_frame(&json!({"op": "check", "source": "fn f() {}"}), b"payload")
        .unwrap();

    const ITERATIONS: usize = 3_000;
    for i in 0..ITERATIONS {
        // 1. tine_syntax::parse & tine_check::check_source
        let code_bytes = if i % 2 == 0 {
            let s = syntax_seeds[i % syntax_seeds.len()];
            prng.mutate_bytes(s, 64)
        } else {
            prng.random_bytes(256)
        };
        let src = String::from_utf8_lossy(&code_bytes);
        let _ = tine_syntax::parse(&src);
        let checked = check_source(
            &src,
            CheckOptions {
                require_entrypoint: i % 3 != 0,
                ..CheckOptions::default()
            },
        );
        if !checked.has_errors()
            && let Ok(module) = tine_bc::compile_program(&checked.program)
        {
            let limits = VmLimits {
                max_fuel: 2_000,
                max_memory_bytes: 256 * 1024,
                max_recursion_depth: 32,
                max_output_bytes: 4096,
                default_max_host_calls: 4,
                max_host_calls_per_cap: BTreeMap::new(),
            };
            if let Ok(mut vm) = Vm::new(module, false, limits) {
                let mut out = vm.run();
                for _ in 0..4 {
                    match out {
                        VmOutcome::HostCall(_) => {
                            out = vm.resume(Err(TineError::PermissionDenied(
                                "fuzz disabled".into(),
                            )));
                        }
                        _ => break,
                    }
                }
            }
        }

        // 2. BcModule::decode (raw + TBC1 header-wrapped)
        let bc_bytes = if i % 2 == 0 {
            prng.mutate_bytes(&bc_seed, 64)
        } else {
            prng.random_bytes(256)
        };
        if let Ok(decoded_bc) = BcModule::decode(&bc_bytes) {
            let _ = decoded_bc.blake3_hash();
        }
        let mut bc_wrapped = Vec::with_capacity(6 + bc_bytes.len());
        bc_wrapped.extend_from_slice(b"TBC1");
        bc_wrapped.extend_from_slice(&tine_bc::FORMAT_VERSION.to_be_bytes());
        bc_wrapped.extend_from_slice(&bc_bytes);
        let _ = BcModule::decode(&bc_wrapped);

        // 3. tine_snap::decode_and_migrate / inspect (raw + valid-checksum wrapped)
        let snap_bytes = if i % 2 == 0 {
            prng.mutate_bytes(&snap_v2_seed, 64)
        } else {
            prng.random_bytes(256)
        };
        let _ = inspect(&snap_bytes);
        let _ = decode_and_migrate(&snap_bytes, 8);

        let mut snap_wrapped = Vec::with_capacity(6 + snap_bytes.len() + 32);
        snap_wrapped.extend_from_slice(tine_snap::MAGIC);
        let ver = match i % 3 {
            0 => tine_snap::VERSION_V3,
            1 => tine_snap::VERSION_V2,
            _ => tine_snap::VERSION_V1,
        };
        snap_wrapped.extend_from_slice(&ver.to_be_bytes());
        snap_wrapped.extend_from_slice(&snap_bytes);
        let digest = blake3::hash(&snap_wrapped);
        snap_wrapped.extend_from_slice(digest.as_bytes());
        let _ = inspect(&snap_wrapped);
        let _ = decode_latest(&snap_wrapped);
        let _ = decode_and_migrate(&snap_wrapped, 8);

        // 4. FrameCodec decode + check_json_depth
        let frame_bytes = if i % 2 == 0 {
            prng.mutate_bytes(&frame_seed, 64)
        } else {
            prng.random_bytes(256)
        };
        let _ = check_json_depth(&frame_bytes, DEFAULT_MAX_JSON_DEPTH);
        let _ = codec.decode_frame_slice(&frame_bytes);
        let _ = codec.decode_frame_body(&frame_bytes, tine_host::DEFAULT_MAX_FRAME_BYTES);
        let _ = codec.read_frame(&mut Cursor::new(&frame_bytes));
    }
}

// ── 3. Bit-for-Bit Determinism Tests ────────────────────────────────────────

#[test]
fn determinism_multi_step_vm_and_host_server_bit_for_bit() {
    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    // 1. HashMap, HashSet, BTreeMap
    let mut hmap: HashMap<String, i64> = HashMap::new();
    let mut hset: HashSet<String> = HashSet::new();
    let mut bmap: BTreeMap<String, i64> = BTreeMap::new();
    for i in 0..8i64 {
        let k = format!("k{i}");
        hmap.insert(k.clone(), i * 3);
        hset.insert(k.clone());
        bmap.insert(k, i * 5);
    }
    let mut hmap_entries: Vec<(String, i64)> = Vec::new();
    for (k, v) in &hmap {
        hmap_entries.push((k.clone(), *v));
    }
    let mut hset_len = hset.len();
    hset.remove("k3");

    // 2. JsonValue
    let mut jdoc = tine_std::json::parse("{\"seed\":7,\"tags\":[\"b\",\"a\"]}")?;
    if let Some(obj) = jdoc.as_object_mut() {
        obj.insert("added".to_string(), JsonValue::Int(42));
    }
    let jstr = tine_std::json::to_string(&jdoc);

    // 3. Regex
    let re = Regex::new("([a-z]+)=([0-9]+)")?;
    let found = re.find_all("a=10 skip b=20");
    let cap_ok = re.captures("a=10").is_some();
    let replaced = re.replace_all("a=10 b=20", "X");

    // 4. diff & hash
    let base_txt = "alpha\nbeta\ngamma\n";
    let next_txt = "alpha\nbeta_v2\ngamma\ndelta\n";
    let dlines = tine_std::diff::diff_lines(base_txt, next_txt);
    let patch = tine_std::diff::unified_diff(base_txt, next_txt, "base.txt", "next.txt");
    let patched = tine_std::diff::apply_patch(base_txt, &patch)?;
    let sha = tine_std::hash::sha256_str(&patched);
    let b3 = tine_std::hash::blake3_str(&patch);

    // 5. clock & rand (before suspension)
    let t0 = cx.clock.now().await?;
    let r_u64 = cx.rand.u64().await?;
    let r_rng = cx.rand.range(100, 200).await?;
    let mut items = vec!["one".to_string(), "two".to_string(), "three".to_string(), "four".to_string()];
    cx.rand.shuffle(&mut items).await?;

    eprintln!("stderr_pre:t0={t0};r={r_u64};range={r_rng};items={items:?}");

    // 6. Multi-step suspension #1 (agents.spawn)
    let h = cx.agents.spawn(Task::new(format!("det:{b3}")).budget_microusd(5000)).await?;

    // 7. Multi-step suspension #2 (agents.wait)
    let rep = cx.agents.wait(&h).await?;
    let t1 = cx.clock.now().await?;

    eprintln!("stderr_post:t1={t1};summary={}", rep.summary());
    println!(
        "stdout:hmap={};hset={}>{};bmap={};json={};re={}#{}#{};diff={};sha={};b3={};t0={};t1={};r={};rng={};items={:?};rep={}",
        hmap_entries.len(),
        hset_len,
        hset.len(),
        bmap.len(),
        jstr,
        found.len(),
        cap_ok,
        replaced,
        dlines.len(),
        sha,
        b3,
        t0,
        t1,
        r_u64,
        r_rng,
        items,
        rep.summary()
    );
    Ok(())
}
"#;

    let run_server_session = |sid: &str| {
        let tmp = TempDir::new().unwrap();
        let mut srv = new_server(&tmp);
        let hc1 = srv.handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": sid,
            "source": source,
            "record_replay_log": true,
            "grant": {},
            "limits": {},
            "clock_seed": 1_700_123_456_000u64,
            "rand_seed": 0x1234_5678_9abc_def0u64,
        })));
        assert_eq!(hc1[0].op(), Some("host_call"), "expected spawn: {hc1:?}");
        assert_eq!(hc1[0].header["method"], "spawn");

        let snap1 = srv.handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "session_id": sid
        })));
        assert_eq!(snap1[0].op(), Some("snapshot"));

        let hc2 = srv.handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": sid,
            "reply": { "ok": true, "value": { "id": "agent-det-1" } }
        })));
        assert_eq!(hc2[0].op(), Some("host_call"));
        assert_eq!(hc2[0].header["method"], "wait");

        let snap2 = srv.handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "session_id": sid
        })));
        assert_eq!(snap2[0].op(), Some("snapshot"));

        let done = srv.handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": sid,
            "reply": {
                "ok": true,
                "value": {
                    "found": true,
                    "summary": "det-ok",
                    "text": "full",
                    "status": "ok",
                    "ok": true,
                    "data": null
                }
            }
        })));
        assert_eq!(done[0].op(), Some("done"));

        (snap1[0].clone(), snap2[0].clone(), done[0].clone())
    };

    let (s1_a, s2_a, done_a) = run_server_session("det_a");
    let (s1_b, s2_b, done_b) = run_server_session("det_b");

    // Bit-for-bit identical V2 snapshots at both suspension points
    assert_eq!(s1_a.payload, s1_b.payload, "snapshot #1 bytes must match");
    assert_eq!(s2_a.payload, s2_b.payload, "snapshot #2 bytes must match");
    assert_eq!(s2_a.header["fuel_used"], s2_b.header["fuel_used"]);

    // Bit-for-bit identical HostServer done metrics & logs
    let stdout_a = done_a.header["stdout"].as_str().unwrap();
    let stderr_a = done_a.header["stderr"].as_str().unwrap();
    assert!(!stdout_a.is_empty());
    assert!(!stderr_a.is_empty());
    assert_eq!(stdout_a, done_b.header["stdout"].as_str().unwrap());
    assert_eq!(stderr_a, done_b.header["stderr"].as_str().unwrap());
    assert_eq!(done_a.header["fuel_used"], done_b.header["fuel_used"]);
    assert_eq!(done_a.header["fn_fuel_stats"], done_b.header["fn_fuel_stats"]);
    assert_eq!(done_a.header["replay_log"], done_b.header["replay_log"]);

    let log_a: HostCallLog = serde_json::from_value(done_a.header["replay_log"].clone()).unwrap();
    let log_b: HostCallLog = serde_json::from_value(done_b.header["replay_log"].clone()).unwrap();
    assert_eq!(log_a, log_b);
    assert!(!log_a.records.is_empty());

    // Restore snapshot #2 into a brand new HostServer session and finish -> identical!
    let tmp_restore = TempDir::new().unwrap();
    let mut srv_restore = new_server(&tmp_restore);
    let restored_hc = srv_restore.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "det_restored",
            "source": source,
            "grant": {},
            "limits": {},
            "clock_ms": s2_a.header["clock_ms"],
            "rng_state": s2_a.header["rng_state"],
            "replay_log": s2_a.header["replay_log"],
        }),
        s2_a.payload.clone(),
    ));
    assert_eq!(restored_hc[0].op(), Some("host_call"));
    assert_eq!(restored_hc[0].header["method"], "wait");
    let done_restored = srv_restore.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "det_restored",
        "reply": {
            "ok": true,
            "value": {
                "found": true,
                "summary": "det-ok",
                "text": "full",
                "status": "ok",
                "ok": true,
                "data": null
            }
        }
    })));
    assert_eq!(done_restored[0].op(), Some("done"));
    assert_eq!(done_restored[0].header["stdout"], done_a.header["stdout"]);
    assert_eq!(done_restored[0].header["stderr"], done_a.header["stderr"]);
    assert_eq!(done_restored[0].header["fuel_used"], done_a.header["fuel_used"]);
    assert_eq!(
        done_restored[0].header["fn_fuel_stats"],
        done_a.header["fn_fuel_stats"]
    );

    // Run across two fresh Vm instances with ReplayHost, checking pause & final V2 snapshot bytes!
    let bc = compile_tine(source);
    let run_vm_with_snapshots = |log: HostCallLog| {
        let replay = ReplayHost::new(log);
        let mut vm = Vm::new_with_profile(
            bc.clone(),
            tine_host::CapProfile::WOT,
            false,
            VmLimits::default(),
        )
        .unwrap();
        let mut pause_snaps: Vec<Vec<u8>> = Vec::new();
        let mut outcome = vm.run();
        loop {
            match outcome {
                VmOutcome::HostCall(req) => {
                    if req.capability == "agents" {
                        pause_snaps.push(snapshot_vm(&vm).unwrap());
                    }
                    let reply = replay.call(req.to_host_request());
                    outcome = vm.resume(reply);
                }
                VmOutcome::Finished(_) => break,
                other => panic!("unexpected VM outcome: {other:?}"),
            }
        }
        assert!(replay.is_exhausted());
        let final_snap = snapshot_vm(&vm).unwrap();
        (
            vm.stdout,
            vm.stderr,
            vm.fuel_used,
            vm.fn_fuel_stats,
            pause_snaps,
            final_snap,
        )
    };

    let (vm1_out, vm1_err, vm1_fuel, vm1_stats, vm1_pauses, vm1_final) =
        run_vm_with_snapshots(log_a.clone());
    let (vm2_out, vm2_err, vm2_fuel, vm2_stats, vm2_pauses, vm2_final) =
        run_vm_with_snapshots(log_a);

    assert_eq!(vm1_out, stdout_a);
    assert_eq!(vm2_out, stdout_a);
    assert_eq!(vm1_err, stderr_a);
    assert_eq!(vm2_err, stderr_a);
    assert_eq!(vm1_fuel, vm2_fuel);
    assert_eq!(vm1_fuel, done_a.header["fuel_used"].as_u64().unwrap());
    assert_eq!(vm1_stats, vm2_stats);
    assert_eq!(vm1_pauses.len(), 2);
    assert_eq!(vm1_pauses[0], s1_a.payload);
    assert_eq!(vm1_pauses[1], s2_a.payload);
    assert_eq!(vm1_pauses, vm2_pauses);
    assert_eq!(vm1_final, vm2_final);
}

#[cfg(unix)]
#[test]
fn fs_grant_ro_rw_deny_symlinks_and_spawn_attenuation_enforced() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let work_dir = tmp.path().join("work");

    std::fs::create_dir_all(repo_dir.join("docs/secret")).unwrap();
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::create_dir_all(repo_dir.join("other")).unwrap();
    std::fs::write(repo_dir.join("docs/guide.md"), "public-guide").unwrap();
    std::fs::write(repo_dir.join("docs/tls.key"), "KEY_DENIED").unwrap();
    std::fs::write(repo_dir.join("docs/secret/token.txt"), "TOKEN_DENIED").unwrap();
    std::fs::write(repo_dir.join("src/lib.rs"), "pub fn ok() {}").unwrap();
    std::fs::write(repo_dir.join("src/notes.txt"), "outside-ro-glob").unwrap();
    std::fs::write(repo_dir.join("other/secret.txt"), "OUTSIDE_RO").unwrap();
    std::fs::write(repo_dir.join("root.key"), "ROOT_KEY_DENIED").unwrap();

    // Symlinks INSIDE repo_dir pointing from allowed `docs/` into denied/outside paths
    symlink(
        repo_dir.join("docs/secret/token.txt"),
        repo_dir.join("docs/link_to_secret"),
    )
    .unwrap();
    symlink(
        repo_dir.join("other/secret.txt"),
        repo_dir.join("docs/link_to_other"),
    )
    .unwrap();
    symlink(
        repo_dir.join("docs/secret"),
        repo_dir.join("docs/link_dir_secret"),
    )
    .unwrap();

    std::fs::create_dir_all(work_dir.join("docs/secret")).unwrap();
    std::fs::create_dir_all(work_dir.join("out/locked")).unwrap();
    std::fs::create_dir_all(work_dir.join("other")).unwrap();
    std::fs::write(work_dir.join("docs/guide.md"), "work-ro-guide").unwrap();
    std::fs::write(work_dir.join("docs/secret/k.txt"), "WORK_SECRET").unwrap();
    std::fs::write(work_dir.join("out/existing.txt"), "work-rw").unwrap();
    std::fs::write(work_dir.join("out/locked/x.txt"), "LOCKED").unwrap();
    std::fs::write(work_dir.join("other/x.txt"), "OUTSIDE").unwrap();
    symlink(
        work_dir.join("docs/guide.md"),
        work_dir.join("out/link_to_ro"),
    )
    .unwrap();

    let guest_src = r#"
use tine_std::prelude::*;

fn is_denied<T>(res: &Result<T>) -> bool {
    matches!(res, Err(TineError::PermissionDenied(_)))
}

pub async fn run(cx: Cx) -> Result<()> {
    // 1. cx.repo: reads allowed in `docs` and `src/*.rs`, blocked on `deny` and outside `ro`.
    assert_eq!(cx.repo.read_to_string("docs/guide.md").await?, "public-guide");
    assert_eq!(cx.repo.read_to_string("src/lib.rs").await?, "pub fn ok() {}");

    assert!(is_denied(&cx.repo.read_to_string("docs/secret/token.txt").await));
    assert!(is_denied(&cx.repo.read("docs/tls.key").await));
    assert!(is_denied(&cx.repo.metadata("docs/secret/token.txt").await));
    assert!(is_denied(&cx.repo.exists("docs/secret/token.txt").await));
    assert!(is_denied(&cx.repo.exists("other/missing_probe.txt").await));
    assert!(is_denied(&cx.repo.read_to_string("src/notes.txt").await));
    assert!(is_denied(&cx.repo.read_to_string("other/secret.txt").await));

    // Symlink bypasses inside repo_root must be blocked on canonical path!
    assert!(is_denied(&cx.repo.read_to_string("docs/link_to_secret").await));
    assert!(is_denied(&cx.repo.read_to_string("docs/link_to_other").await));
    assert!(is_denied(&cx.repo.file("docs/link_to_secret").await));
    assert!(is_denied(&cx.repo.subdir("docs/link_dir_secret").await));

    // `subdir` / `file` / `read_dir` / `glob` enforcement & filtering on cx.repo
    assert!(is_denied(&cx.repo.subdir("docs/secret").await));
    assert!(is_denied(&cx.repo.subdir("other").await));
    assert!(is_denied(&cx.repo.file("docs/secret/token.txt").await));
    assert!(is_denied(&cx.repo.file("docs/tls.key").await));
    assert!(is_denied(&cx.repo.file("other/secret.txt").await));
    assert!(is_denied(&cx.repo.read_dir("docs/secret").await));
    assert!(is_denied(&cx.repo.read_dir("other").await));

    let root_entries = cx.repo.read_dir(".").await?;
    let root_names: Vec<String> = root_entries.into_iter().map(|e| e.name).collect();
    assert_eq!(root_names, vec!["docs".to_string(), "src".to_string()]);

    let docs_entries = cx.repo.read_dir("docs").await?;
    let docs_names: Vec<String> = docs_entries.into_iter().map(|e| e.name).collect();
    assert_eq!(docs_names, vec!["guide.md".to_string()]);

    let globbed = cx.repo.glob("**/*").await?;
    assert_eq!(
        globbed,
        vec!["docs/guide.md".to_string(), "src/lib.rs".to_string()]
    );

    let docs_sub = cx.repo.subdir("docs").await?;
    assert!(!docs_sub.is_writable());
    assert!(is_denied(&docs_sub.read_to_string("secret/token.txt").await));
    assert!(is_denied(&docs_sub.write("pwn.txt", "no").await));
    let f_ro = docs_sub.file("guide.md").await?;
    assert!(!f_ro.is_writable());
    assert_eq!(f_ro.read_to_string().await?, "public-guide");

    // 2. cx.work: writes allowed only in `rw` (`out`) and blocked in `ro` (`docs`), `deny`, or outside.
    assert_eq!(cx.work.read_to_string("docs/guide.md").await?, "work-ro-guide");
    assert!(is_denied(&cx.work.write("docs/guide.md", "overwrite").await));
    assert!(is_denied(&cx.work.write_bytes("docs/new.bin", &[1, 2]).await));
    assert!(is_denied(&cx.work.create_dir_all("docs/sub").await));
    assert!(is_denied(&cx.work.remove_file("docs/guide.md").await));
    assert!(is_denied(&cx.work.rename("docs/guide.md", "out/stolen.md").await));
    assert!(is_denied(&cx.work.write("other/pwn.txt", "no").await));
    assert!(is_denied(&cx.work.write("out/locked/pwn.txt", "no").await));
    assert!(is_denied(&cx.work.write("out/app.key", "no").await));
    assert!(is_denied(&cx.work.read_to_string("out/locked/x.txt").await));
    assert!(is_denied(&cx.work.write("out/link_to_ro", "symlink-bypass").await));
    assert!(is_denied(&cx.work.rename("out", "out_moved").await));

    let work_docs = cx.work.subdir("docs").await?;
    assert!(!work_docs.is_writable());
    assert!(is_denied(&work_docs.write("pwn.txt", "no").await));
    let work_ro_file = cx.work.file("docs/guide.md").await?;
    assert!(!work_ro_file.is_writable());

    let work_out_ro = cx.work.subdir("out").await?.read_only();
    assert!(!work_out_ro.is_writable());
    assert!(is_denied(&work_out_ro.write("ro_pwn.txt", "no").await));

    cx.work.create_dir_all("out/sub").await?;
    cx.work.write("out/sub/ok.txt", "written").await?;
    cx.work.rename("out/sub/ok.txt", "out/sub/renamed.txt").await?;
    assert_eq!(cx.work.read_to_string("out/sub/renamed.txt").await?, "written");

    // 3. Forged/widened child grants in `agents.spawn` must be rejected by HostServer before brain.
    assert!(is_denied(&cx.agents.spawn(
        Task::new("widen-repo-rw").grant(Grant::Dir {
            capability: "repo".to_string(),
            root: "docs".to_string(),
            writable: true,
        })
    ).await));
    assert!(is_denied(&cx.agents.spawn(
        Task::new("widen-work-ro-to-rw").grant(Grant::Dir {
            capability: "work".to_string(),
            root: "docs".to_string(),
            writable: true,
        })
    ).await));
    assert!(is_denied(&cx.agents.spawn(
        Task::new("grant-denied-dir").grant(Grant::Dir {
            capability: "work".to_string(),
            root: "docs/secret".to_string(),
            writable: false,
        })
    ).await));
    assert!(is_denied(&cx.agents.spawn(
        Task::new("widen-work-file-rw").grant(Grant::File {
            capability: "work".to_string(),
            path: "docs/guide.md".to_string(),
            writable: true,
        })
    ).await));
    assert!(is_denied(&cx.agents.spawn(
        Task::new("grant-outside-ro-file").grant(Grant::File {
            capability: "repo".to_string(),
            path: "other/secret.txt".to_string(),
            writable: false,
        })
    ).await));

    // Valid attenuated child grants succeed and reach the brain.
    let valid_dir = cx.work.subdir("out").await?;
    let valid_file = cx.repo.file("docs/guide.md").await?.read_only();
    let child = cx.agents.spawn(
        Task::new("valid-child")
            .grant(valid_dir)
            .grant(valid_file)
    ).await?;
    let rep = cx.agents.wait(&child).await?;
    println!("fs_grant_ok:{}", rep.summary());
    Ok(())
}
"#;

    let mut srv = new_server(&tmp);
    let first = srv.handle_frame(&start_frame(
        "fs-grant-hardening",
        guest_src,
        json!({
            "profile": "local",
            "repo_dir": repo_dir,
            "work_dir": work_dir,
            "host_extra_tag": "v1",
            "fs": {
                "ro": ["./docs/", "src/*.rs"],
                "rw": ["out"],
                "deny": ["docs/secret", "**/*.key", "out/locked/**"],
                "unknown_meta": 123
            }
        }),
        json!({}),
    ));

    // The ONLY `host_call` reaching the brain should be the final valid `agents.spawn` + `agents.wait`!
    let hc1 = &first[0];
    assert_eq!(hc1.op(), Some("host_call"), "unexpected frame: {hc1:?}");
    assert_eq!(hc1.header["capability"], "agents");
    assert_eq!(hc1.header["method"], "spawn");
    assert_eq!(hc1.header["args"]["prompt"], "valid-child");

    let r2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "fs-grant-hardening",
        "reply": { "ok": true, "value": { "id": "child-1" } }
    })));
    assert_eq!(r2[0].op(), Some("host_call"));
    assert_eq!(r2[0].header["method"], "wait");

    let done = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "fs-grant-hardening",
        "reply": {
            "ok": true,
            "value": {
                "found": true,
                "summary": "all-checked",
                "text": "",
                "status": "ok",
                "ok": true,
                "data": null
            }
        }
    })));
    assert_eq!(done[0].op(), Some("done"), "unexpected done: {done:?}");
    assert_eq!(done[0].header["stdout"], "fs_grant_ok:all-checked\n");
    assert_eq!(
        std::fs::read_to_string(work_dir.join("docs/guide.md")).unwrap(),
        "work-ro-guide"
    );
    assert!(!work_dir.join("other/pwn.txt").exists());
    assert!(!work_dir.join("out/app.key").exists());
}
