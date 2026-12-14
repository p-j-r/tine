use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::Arc;

use tempfile::TempDir;
use tine_bc::{BcModule, compile_program};
use tine_check::{CapProfile, CheckOptions, check_source};
use tine_std::TineError;
use tine_std::host::{
    AgentReplyRule, HostBackend, HostCallLog, ReplayHost, SimFixture, SimHost,
};
use tine_std::json::Value as JsonValue;
use tine_vm::{
    CapEntry, CapId, HeapObj, Value, Vm, VmError, VmLimits, VmOutcome, VmSnapshotData,
};

use tine_snap::{
    LATEST_VERSION, REPLAY_HEADER_KIND, REPLAY_HEADER_VERSION, ReplayLogHeader, ReplaySession,
    SnapError, VERSION_V1, VERSION_V2, VERSION_V3, decode_latest, encode_v1, encode_v2, encode_v3,
    inspect, migrate_to_latest, migrate_v1_to_v2, migrate_v2_to_v3, read_replay_jsonl,
    read_replay_jsonl_with_header, restore_vm, sign_snapshot, snapshot_vm, verify_snapshot,
    write_replay_jsonl, write_replay_jsonl_with_header,
};

fn compile_tine(src: &str) -> BcModule {
    let check_out = check_source(
        src,
        CheckOptions {
            require_entrypoint: true,
            ..CheckOptions::all()
        },
    );
    assert!(
        !check_out.has_errors(),
        "tine_check failed:\n{}",
        check_out.render("<test>")
    );
    compile_program(&check_out.program).expect("compile_program should succeed")
}

fn assert_ok_unit(vm: &Vm, outcome: VmOutcome) {
    match outcome {
        VmOutcome::Finished(Value::Heap(hid)) => match vm.heap.get(hid).expect("heap") {
            HeapObj::Result(Ok(Value::Unit)) => {}
            other => panic!("expected Ok(()), got {other:?}\nstdout:\n{}", vm.stdout),
        },
        other => panic!("expected Finished(Ok(())), got {other:?}\nstdout:\n{}", vm.stdout),
    }
}

fn collect_work_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read work dir")
            .filter_map(|e| e.ok())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            if p.is_dir() {
                walk(base, &p, out);
            } else if p.is_file() {
                let rel = p
                    .strip_prefix(base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                out.insert(rel, fs::read(&p).expect("read work file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn make_multi_step_repo() -> (TempDir, SimFixture) {
    let repo_dir = TempDir::new().expect("create repo tempdir");
    fs::create_dir_all(repo_dir.path().join("routes")).expect("mkdir routes");
    fs::write(
        repo_dir.path().join("routes/alpha.rs"),
        "pub fn alpha() -> i64 { 10 }\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("routes/beta.rs"),
        "pub fn beta() -> i64 { 20 }\n",
    )
    .unwrap();
    fs::write(
        repo_dir.path().join("manifest.json"),
        "{\"service\":\"auth\",\"version\":3}",
    )
    .unwrap();

    let fixture = SimFixture {
        id: "snap_multi_step".to_string(),
        category: "snapshot_test".to_string(),
        clock_seed: 1_700_000_000_123,
        rand_seed: 42_4242,
        allow_exec: false,
        agents: vec![
            AgentReplyRule {
                prompt_contains: "alpha.rs".to_string(),
                found: true,
                summary: "alpha checked".to_string(),
                text: "ok-alpha".to_string(),
                status: "ok".to_string(),
                ok: true,
                data: JsonValue::Int(101),
            },
            AgentReplyRule {
                prompt_contains: "beta.rs".to_string(),
                found: false,
                summary: "beta clean".to_string(),
                text: "ok-beta".to_string(),
                status: "ok".to_string(),
                ok: true,
                data: JsonValue::Int(202),
            },
        ],
        ..SimFixture::default()
    };

    (repo_dir, fixture)
}

const MULTI_STEP_SRC: &str = r#"
use tine_std::prelude::*;
use tine_std::json;
use tine_std::regex::Regex;

pub async fn run(cx: Cx) -> Result<()> {
    let files = cx.repo.glob("routes/*.rs").await?;
    let manifest_raw = cx.repo.read_to_string("manifest.json").await?;
    let manifest = json::parse(&manifest_raw)?;
    let svc = manifest["service"].as_str().unwrap_or("unknown").to_string();
    let re = Regex::new(r"pub fn (\w+)")?;

    let mut handles = Vec::new();
    let mut map: HashMap<String, i64> = HashMap::new();
    let mut names: HashSet<String> = HashSet::new();
    for (idx, path) in files.iter().enumerate() {
        let body = cx.repo.read_to_string(path).await?;
        if let Some(cap) = re.captures(&body) {
            if let Some(fn_name) = cap.as_str(1) {
                names.insert(fn_name.to_string());
            }
        }
        map.insert(path.clone(), body.len() as i64);
        let task = Task::new(format!("Inspect {path} #{idx}")).budget_microusd(100_000);
        handles.push(cx.agents.spawn(task).await?);
    }

    let reports = join_all(handles).await;
    let t0 = cx.clock.now().await?;
    let r0 = cx.rand.u64().await?;
    let t1 = cx.clock.now().await?;

    let mut summary = format!("svc={svc} names={} t0={t0} t1={t1} r0={r0}\n", names.len());
    for (i, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let score = rep.data().as_i64().unwrap_or(-1);
            let bytes = map.get(&files[i]).copied().unwrap_or(0);
            summary.push_str(&format!(
                "{}|{}|found={}|score={}|bytes={}\n",
                files[i],
                rep.summary(),
                rep.found(),
                score,
                bytes
            ));
        }
    }

    cx.work.write("audit.txt", &summary).await?;
    print!("{summary}");
    Ok(())
}
"#;

#[test]
fn suspension_point_roundtrip_at_every_step() {
    let (repo_dir, fixture) = make_multi_step_repo();
    let module = compile_tine(MULTI_STEP_SRC);
    let limits = VmLimits::default();

    // 1. Uninterrupted baseline execution
    let host_base = SimHost::new(repo_dir.path(), fixture.clone()).expect("SimHost base");
    let mut vm_base = Vm::new(module.clone(), false, limits.clone()).expect("Vm base");
    let base_out = vm_base.run_with_backend(&host_base);
    assert_ok_unit(&vm_base, base_out);

    let expected_stdout = vm_base.stdout.clone();
    let expected_fuel = vm_base.fuel_used;
    let expected_fn_stats = vm_base.fn_fuel_stats.clone();
    let expected_log = host_base.take_log();
    let expected_work = collect_work_files(host_base.work_path());
    assert!(
        expected_log.records.len() >= 9,
        "expected >= 9 host calls, got {}",
        expected_log.records.len()
    );
    assert!(expected_work.contains_key("audit.txt"));

    // 2. Snapshot + authenticate + inspect + restore into a fresh VM at EVERY suspension point
    let host_step = SimHost::new(repo_dir.path(), fixture).expect("SimHost stepped");
    let secret = b"brain-hmac-secret-test-key";
    let mut vm = Vm::new(module.clone(), false, limits).expect("Vm stepped");
    let mut outcome = vm.run();
    let mut suspension_count = 0usize;

    loop {
        match outcome {
            VmOutcome::HostCall(req) => {
                suspension_count += 1;

                let snap_bytes = snapshot_vm(&vm).expect("snapshot_vm");
                let tag = sign_snapshot(secret, &snap_bytes);
                assert!(verify_snapshot(secret, &snap_bytes, &tag));

                let meta = inspect(&snap_bytes).expect("inspect");
                assert_eq!(meta.magic, *b"TINE");
                assert_eq!(meta.version, VERSION_V3);
                assert_eq!(meta.bytecode_hash, module.blake3_hash());
                assert_eq!(meta.fuel_used, vm.fuel_used);
                assert_eq!(meta.heap_bytes, vm.heap.used_bytes);
                assert_eq!(meta.frame_count, vm.frames.len());
                assert!(!meta.finished);
                let pending_meta = meta.pending_host_call.expect("pending host call meta");
                assert_eq!(pending_meta.capability, req.capability);
                assert_eq!(pending_meta.method, req.method);

                let mut fresh_vm = restore_vm(&snap_bytes, module.clone()).expect("restore_vm");
                assert_eq!(
                    VmSnapshotData::from_vm(&vm),
                    VmSnapshotData::from_vm(&fresh_vm),
                    "restored VM state diverged at suspension #{suspension_count}"
                );

                let reply = host_step.call(req.to_host_request());
                outcome = fresh_vm.resume(reply);
                vm = fresh_vm;
            }
            other => {
                assert_ok_unit(&vm, other);
                break;
            }
        }
    }

    assert_eq!(suspension_count, expected_log.records.len());
    assert_eq!(vm.stdout, expected_stdout);
    assert_eq!(vm.fuel_used, expected_fuel);
    assert_eq!(vm.fn_fuel_stats, expected_fn_stats);
    assert_eq!(host_step.take_log(), expected_log);
    assert_eq!(collect_work_files(host_step.work_path()), expected_work);

    // 3. Finished snapshot round-trip
    let finished_snap = snapshot_vm(&vm).expect("snapshot finished VM");
    let finished_meta = inspect(&finished_snap).expect("inspect finished");
    assert!(finished_meta.finished);
    assert!(finished_meta.pending_host_call.is_none());
    let restored_finished = restore_vm(&finished_snap, module).expect("restore finished");
    assert_eq!(restored_finished.stdout, expected_stdout);
    assert_eq!(restored_finished.fuel_used, expected_fuel);
    assert!(restored_finished.finished);
}

#[test]
fn speculative_branching_three_independent_replies() {
    let src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let prefix = cx.repo.read_to_string("prefix.txt").await?;
        match cx.rand.u64().await {
            Ok(n) => {
                if n % 2 == 0 {
                    let t = cx.clock.now().await?;
                    print!("{prefix}:even:{n}:{t}");
                } else {
                    print!("{prefix}:odd:{n}");
                }
            }
            Err(_) => {
                print!("{prefix}:rand-err");
            }
        }
        Ok(())
    }
    "#;
    let module = compile_tine(src);
    let mut vm = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");

    // Step 1: repo.read_to_string("prefix.txt")
    match vm.run() {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "repo");
            assert_eq!(req.method, "read_to_string");
        }
        other => panic!("expected repo.read_to_string, got {other:?}"),
    }

    // Step 2: suspends at rand.u64
    match vm.resume(Ok(JsonValue::String("branch".to_string()))) {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "rand");
            assert_eq!(req.method, "u64");
        }
        other => panic!("expected rand.u64, got {other:?}"),
    }

    // Snapshot right before branching on rand.u64 reply
    let branch_snap = snapshot_vm(&vm).expect("snapshot at branch point");
    let mut branch_a = restore_vm(&branch_snap, module.clone()).expect("restore A");
    let mut branch_b = restore_vm(&branch_snap, module.clone()).expect("restore B");
    let mut branch_c = restore_vm(&branch_snap, module).expect("restore C");

    // Branch A: even number -> suspends again on clock.now, then finishes
    match branch_a.resume(Ok(JsonValue::String("42".to_string()))) {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "clock");
            assert_eq!(req.method, "now");
        }
        other => panic!("branch A expected clock.now, got {other:?}"),
    }
    let out_a = branch_a.resume(Ok(JsonValue::Int(777)));
    assert_ok_unit(&branch_a, out_a);
    assert_eq!(branch_a.stdout, "branch:even:42:777");

    // Branch B: odd number -> finishes directly without calling clock.now
    let out_b = branch_b.resume(Ok(JsonValue::String("43".to_string())));
    assert_ok_unit(&branch_b, out_b);
    assert_eq!(branch_b.stdout, "branch:odd:43");

    // Branch C: host error -> takes Err arm cleanly
    let out_c = branch_c.resume(Err(TineError::Host("entropy unavailable".into())));
    assert_ok_unit(&branch_c, out_c);
    assert_eq!(branch_c.stdout, "branch:rand-err");

    // Verify independent divergence in stdout, fuel, and host call counters
    assert_ne!(branch_a.stdout, branch_b.stdout);
    assert_ne!(branch_b.stdout, branch_c.stdout);
    assert_eq!(branch_a.host_calls_used, 3);
    assert_eq!(branch_b.host_calls_used, 2);
    assert_eq!(branch_c.host_calls_used, 2);
    assert!(branch_a.fuel_used > branch_b.fuel_used);
}

#[test]
fn v1_to_v2_migration_and_resumption() {
    let src = r#"
    use tine_std::prelude::*;
    fn helper(x: i64) -> i64 { x * 3 + 1 }
    pub async fn run(cx: Cx) -> Result<()> {
        let a = cx.clock.now().await?;
        let b = cx.rand.u64().await?;
        print!("{}|{}", helper(a as i64), b);
        Ok(())
    }
    "#;
    let module = compile_tine(src);
    let mut vm_ref = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");

    // Suspend at clock.now
    assert!(matches!(vm_ref.run(), VmOutcome::HostCall(_)));

    // Encode a real V1 snapshot fixture
    let snap_data = VmSnapshotData::from_vm(&vm_ref);
    let v1_bytes = encode_v1(&snap_data).expect("encode_v1");

    // Inspect reports version 1
    let meta_v1 = inspect(&v1_bytes).expect("inspect V1");
    assert_eq!(meta_v1.version, VERSION_V1);
    assert_eq!(meta_v1.bytecode_hash, module.blake3_hash());
    assert_eq!(
        meta_v1.pending_host_call.as_ref().map(|p| p.capability.as_str()),
        Some("clock")
    );

    // decode_latest rejects V1
    assert_eq!(
        decode_latest(&v1_bytes),
        Err(SnapError::UnsupportedVersion(VERSION_V1))
    );

    // migrate_v1_to_v2 upgrades V1 -> V2
    let v2_bytes = migrate_v1_to_v2(&v1_bytes, module.functions.len()).expect("migrate_v1_to_v2");
    let meta_v2 = inspect(&v2_bytes).expect("inspect migrated V2");
    assert_eq!(meta_v2.version, VERSION_V2);

    // decode_latest rejects V2 now that LATEST_VERSION is V3
    assert_eq!(
        decode_latest(&v2_bytes),
        Err(SnapError::UnsupportedVersion(VERSION_V2))
    );

    // migrate_v2_to_v3 upgrades V2 -> V3
    let v3_from_v2 = migrate_v2_to_v3(&v2_bytes).expect("migrate_v2_to_v3");
    let meta_v3_from_v2 = inspect(&v3_from_v2).expect("inspect migrated V3 from V2");
    assert_eq!(meta_v3_from_v2.version, LATEST_VERSION);

    // migrate_to_latest upgrades V1 -> V2 -> V3 and V2 -> V3
    let v3_bytes = migrate_to_latest(&v1_bytes, module.functions.len()).expect("migrate_to_latest");
    let meta_v3 = inspect(&v3_bytes).expect("inspect migrated V3");
    assert_eq!(meta_v3.version, LATEST_VERSION);
    assert_eq!(v3_bytes, v3_from_v2);
    assert_eq!(
        migrate_to_latest(&v2_bytes, module.functions.len()).expect("migrate V2 to V3"),
        v3_bytes
    );

    // migrate_to_latest on V3 is a validated no-op
    let v3_noop = migrate_to_latest(&v3_bytes, module.functions.len()).expect("migrate V3 noop");
    assert_eq!(v3_noop, v3_bytes);

    // migrate_v1_to_v2 rejects V2/V3; migrate_v2_to_v3 rejects V1/V3
    assert_eq!(
        migrate_v1_to_v2(&v2_bytes, module.functions.len()),
        Err(SnapError::UnsupportedVersion(VERSION_V2))
    );
    assert_eq!(
        migrate_v2_to_v3(&v3_bytes),
        Err(SnapError::UnsupportedVersion(VERSION_V3))
    );
    assert_eq!(
        migrate_v2_to_v3(&v1_bytes),
        Err(SnapError::UnsupportedVersion(VERSION_V1))
    );

    // V3, migrated V2, and direct V1 all restore cleanly and resume identically to reference
    let mut vm_from_v3 = restore_vm(&v3_bytes, module.clone()).expect("restore migrated V3");
    let mut vm_from_v2 = restore_vm(&v2_bytes, module.clone()).expect("restore V2 directly");
    let mut vm_from_v1 = restore_vm(&v1_bytes, module).expect("restore V1 directly");

    for v in [
        &mut vm_ref,
        &mut vm_from_v3,
        &mut vm_from_v2,
        &mut vm_from_v1,
    ] {
        let mid = v.resume(Ok(JsonValue::Int(10)));
        assert!(matches!(mid, VmOutcome::HostCall(ref r) if r.capability == "rand"));
        let fin = v.resume(Ok(JsonValue::String("99".to_string())));
        assert_ok_unit(v, fin);
    }

    assert_eq!(vm_from_v3.stdout, "31|99");
    assert_eq!(vm_from_v3.stdout, vm_ref.stdout);
    assert_eq!(vm_from_v1.stdout, vm_ref.stdout);
    assert_eq!(vm_from_v2.stdout, vm_ref.stdout);
    assert_eq!(vm_from_v3.fuel_used, vm_ref.fuel_used);
    assert_eq!(vm_from_v2.fuel_used, vm_ref.fuel_used);
    assert_eq!(vm_from_v1.fuel_used, vm_ref.fuel_used);
    assert_eq!(vm_from_v3.fn_fuel_stats, vm_ref.fn_fuel_stats);
    assert_eq!(vm_from_v2.fn_fuel_stats, vm_ref.fn_fuel_stats);
}

#[test]
fn replay_jsonl_roundtrip_and_bit_exact_vm_replay() {
    let (repo_dir, fixture) = make_multi_step_repo();
    let module = compile_tine(MULTI_STEP_SRC);

    // Record live SimHost run
    let sim_host = SimHost::new(repo_dir.path(), fixture).expect("SimHost");
    let mut vm_live = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    let live_out = vm_live.run_with_backend(&sim_host);
    assert_ok_unit(&vm_live, live_out);

    let log: HostCallLog = sim_host.take_log();
    let jsonl = write_replay_jsonl(&log).expect("write_replay_jsonl");
    assert_eq!(jsonl.lines().count(), log.records.len());

    // JSONL round-trip preserves exact HostCallLog and canonical formatting
    let parsed_log = read_replay_jsonl(&format!("\n{jsonl}\n")).expect("read_replay_jsonl");
    assert_eq!(parsed_log, log);
    let jsonl_again = write_replay_jsonl(&parsed_log).expect("re-write jsonl");
    assert_eq!(jsonl_again, jsonl);

    // 1. Replay via tine_std::host::ReplayHost
    let replay_host = ReplayHost::new(parsed_log.clone());
    let mut vm_replay_host = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    let replay_out = vm_replay_host.run_with_backend(&replay_host);
    assert_ok_unit(&vm_replay_host, replay_out);
    assert!(replay_host.is_exhausted());
    assert_eq!(vm_replay_host.stdout, vm_live.stdout);
    assert_eq!(vm_replay_host.fuel_used, vm_live.fuel_used);
    assert_eq!(vm_replay_host.fn_fuel_stats, vm_live.fn_fuel_stats);

    // 2. Replay via ReplaySession with mid-execution snapshot + restore
    let session = ReplaySession::from_jsonl(&jsonl).expect("ReplaySession::from_jsonl");
    let mut vm_sess = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");

    // Step through first 4 host calls
    for _ in 0..4 {
        let out = session.step_vm(&mut vm_sess).expect("step_vm");
        assert!(matches!(out, VmOutcome::HostCall(_)));
    }
    let mid_snap = encode_v3(&VmSnapshotData::from_vm(&vm_sess)).expect("encode mid snap");
    let mut vm_resumed = restore_vm(&mid_snap, module).expect("restore mid replay");

    let sess_out = session.run_vm(&mut vm_resumed).expect("run_vm");
    assert_ok_unit(&vm_resumed, sess_out);
    assert!(session.is_exhausted());
    assert_eq!(vm_resumed.stdout, vm_live.stdout);
    assert_eq!(vm_resumed.fuel_used, vm_live.fuel_used);
    assert_eq!(vm_resumed.fn_fuel_stats, vm_live.fn_fuel_stats);

    // 2b. Replay via ReplaySession as HostBackend (`vm.run_with_backend(&session_backend)`)
    let session_backend = ReplaySession::from_jsonl(&jsonl).expect("ReplaySession backend");
    let mut vm_backend = Vm::new(compile_tine(MULTI_STEP_SRC), false, VmLimits::default()).unwrap();
    let backend_out = vm_backend.run_with_backend(&session_backend);
    assert_ok_unit(&vm_backend, backend_out);
    assert!(session_backend.is_exhausted());
    assert_eq!(vm_backend.stdout, vm_live.stdout);
    assert_eq!(vm_backend.fuel_used, vm_live.fuel_used);

    // 3. Mismatch and exhaustion errors in ReplaySession
    assert!(matches!(
        read_replay_jsonl("not valid json\n"),
        Err(SnapError::Replay(_))
    ));
    let mut bad_log = parsed_log;
    bad_log.records[0].method = "wrong_method".to_string();
    let bad_session = ReplaySession::new(bad_log);
    let mut vm_bad = Vm::new(compile_tine(MULTI_STEP_SRC), false, VmLimits::default()).unwrap();
    assert!(matches!(
        bad_session.run_vm(&mut vm_bad),
        Err(SnapError::Replay(_))
    ));
}

#[test]
fn b1_v3_snapshot_preserves_new_number_types_and_v2_rejects() {
    let src = r#"
use tine_std::prelude::*;
use std::collections::BTreeMap;

pub async fn run(cx: Cx) -> Result<()> {
    let a: i8 = -128;
    let b: i16 = 32000;
    let c: u16 = 65500;
    let d: isize = -999;
    let e: i128 = i128::MIN + 7;
    let f: u128 = u128::MAX - 5;
    let g: f32 = -0.0f32;
    let h: f32 = 1.1f32;
    let mut map: BTreeMap<u16, f32> = BTreeMap::new();
    map.insert(c, h);
    let _t = cx.clock.now().await?;
    println!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        a, b, c, d, e, f, g.is_sign_negative(), h, map.get(&65500u16).copied().unwrap_or(0.0)
    );
    Ok(())
}
"#;
    let module = compile_tine(src);
    let mut vm_ref = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    assert!(matches!(vm_ref.run(), VmOutcome::HostCall(_)));

    let v3_bytes = snapshot_vm(&vm_ref).expect("snapshot_vm V3");
    let meta = inspect(&v3_bytes).expect("inspect V3");
    assert_eq!(meta.version, VERSION_V3);

    // V3-only values/keys cannot be encoded into V2
    let mut decoded = decode_latest(&v3_bytes).expect("decode_latest V3");
    assert_eq!(
        encode_v2(&decoded),
        Err(SnapError::UnsupportedVersion(VERSION_V2))
    );

    // Also verify f32 custom NaN bit pattern survives V3 snapshot roundtrip
    let nan32 = f32::from_bits(0x7fc1_2345);
    decoded.frames[0].regs.push(Value::F32(nan32));
    let nan_v3 = encode_v3(&decoded).expect("encode nan f32 V3");
    let nan_dec = decode_latest(&nan_v3).expect("decode nan f32 V3");
    match nan_dec.frames[0].regs.last() {
        Some(Value::F32(v)) => assert_eq!(v.to_bits(), nan32.to_bits()),
        other => panic!("expected Value::F32, got {other:?}"),
    }

    // Restored V3 VM produces identical stdout & fuel to un-suspended VM
    let mut vm_restored = restore_vm(&v3_bytes, module).expect("restore_vm V3");
    let out_ref = vm_ref.resume(Ok(JsonValue::Int(1)));
    let out_res = vm_restored.resume(Ok(JsonValue::Int(1)));
    assert_ok_unit(&vm_ref, out_ref);
    assert_ok_unit(&vm_restored, out_res);
    assert_eq!(vm_restored.stdout, vm_ref.stdout);
    assert!(vm_ref.stdout.contains("|-128") || vm_ref.stdout.starts_with("-128|32000|65500|-999|"));
    assert!(vm_ref.stdout.ends_with("|true|1.1|1.1\n"));
}

#[test]
fn b2_v3_snapshot_preserves_user_iter_and_fmt_across_suspend() {
    use tine_check::hir::{FormatMode, FormatSegment, FormatSpec};
    use tine_snap::encode_v2;
    use tine_vm::format_and_traits::{
        FmtFrame, FmtValuePhase, FormatEvalState, FormatFinishTarget,
    };
    use tine_vm::heap::{DebugBuilderKind, DebugBuilderState, FmtState, HeapSlot};
    use tine_vm::iter::{IterEvalState, IterFinishTarget, IterFrame, IterFramePhase, IterNode};
    use tine_vm::value::HeapId;
    use tine_vm::vm::ReturnTarget;

    let src = r#"
use tine_std::prelude::*;
use std::fmt::{self, Debug, Display, Formatter};

struct Stepper {
    n: i32,
}

impl Iterator for Stepper {
    type Item = i32;
    fn next(&mut self) -> Option<i32> {
        if self.n <= 0 {
            None
        } else {
            let v = self.n;
            self.n -= 1;
            Some(v)
        }
    }
}

impl Display for Stepper {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.pad(&format!("step={}", self.n))
    }
}

impl Debug for Stepper {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("Stepper").field("n", &self.n).finish()
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let mut it = Stepper { n: 4 };
    let first = it.next().unwrap();
    let s1 = format!("{:>9}", it);
    let _t = cx.clock.now().await?;
    let rest: Vec<i32> = it.map(|x| x * 10).collect();
    println!("{}|{}|{:?}|{:?}", first, s1, Stepper { n: 9 }, rest);
    Ok(())
}
"#;
    let module = compile_tine(src);
    let mut vm_ref = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    assert!(matches!(vm_ref.run(), VmOutcome::HostCall(_)));

    let v3_bytes = snapshot_vm(&vm_ref).expect("snapshot_vm V3");
    assert_eq!(inspect(&v3_bytes).expect("inspect V3").version, VERSION_V3);

    // Restore and resume mid-run over Stepper iterator and custom Display/Debug
    let mut vm_res = restore_vm(&v3_bytes, module).expect("restore_vm V3");
    let out_ref = vm_ref.resume(Ok(JsonValue::Int(42)));
    let out_res = vm_res.resume(Ok(JsonValue::Int(42)));
    assert_ok_unit(&vm_ref, out_ref);
    assert_ok_unit(&vm_res, out_res);
    assert_eq!(vm_res.stdout, vm_ref.stdout);
    assert_eq!(vm_res.fuel_used, vm_ref.fuel_used);
    assert_eq!(vm_ref.stdout, "4|   step=3|Stepper { n: 9 }|[30, 20, 10]\n");

    // Roundtrip V3 codec over all active B2 mid-pipeline states (`FormatEvalState`,
    // `Formatter`, `DebugBuilder`, `DynError`, `Once`, `Repeat`, `Empty`, `FromFn`,
    // `Successors`, `UserIter`, `FeedFormat`, `FmtAdvance`) and verify V2 rejects them.
    let mut data = decode_latest(&v3_bytes).expect("decode_latest");
    let fmt_hid = HeapId(data.heap.slots.len() as u32);
    data.heap.slots.push(HeapSlot {
        byte_cost: 64,
        obj: HeapObj::Formatter(FmtState {
            buf: "hi".to_string(),
            width: Some(6),
            precision: Some(3),
            fill: '*',
            align: Some(1),
            alternate: true,
            sign_plus: false,
            sign_zero: false,
        }),
    });
    let dbg_hid = HeapId(data.heap.slots.len() as u32);
    data.heap.slots.push(HeapSlot {
        byte_cost: 64,
        obj: HeapObj::DebugBuilder(DebugBuilderState {
            kind: DebugBuilderKind::Map,
            fmt_hid,
            name: String::new(),
            entries: vec![(Some("k".to_string()), "1".to_string())],
            pending_key: Some("k2".to_string()),
            non_exhaustive: false,
            alternate: true,
        }),
    });
    let dyn_hid = HeapId(data.heap.slots.len() as u32);
    data.heap.slots.push(HeapSlot {
        byte_cost: 16,
        obj: HeapObj::DynError(Value::FmtError),
    });
    let it_hid = HeapId(data.heap.slots.len() as u32);
    data.heap.slots.push(HeapSlot {
        byte_cost: 64,
        obj: HeapObj::Iter(IterNode::UserIter {
            state: Value::FmtAlignment(2),
            next_fn: 0,
            next_back_fn: Some(1),
            len_fn: None,
        }),
    });
    data.heap.slots.push(HeapSlot {
        byte_cost: 32,
        obj: HeapObj::Iter(IterNode::Once {
            item: Some(Value::I32(7)),
        }),
    });
    data.heap.slots.push(HeapSlot {
        byte_cost: 32,
        obj: HeapObj::Iter(IterNode::Repeat {
            item: Value::Bool(true),
        }),
    });
    data.heap.slots.push(HeapSlot {
        byte_cost: 16,
        obj: HeapObj::Iter(IterNode::Empty),
    });
    data.heap.slots.push(HeapSlot {
        byte_cost: 32,
        obj: HeapObj::Iter(IterNode::FromFn {
            closure: Value::FnPtr(0),
        }),
    });
    data.heap.slots.push(HeapSlot {
        byte_cost: 48,
        obj: HeapObj::Iter(IterNode::Successors {
            next: Some(Value::I32(1)),
            cur_item: Some(Value::I32(0)),
            func: Value::FnPtr(1),
        }),
    });
    data.heap.used_bytes += 64 + 64 + 16 + 64 + 32 + 32 + 16 + 32 + 48;
    data.heap.peak_bytes = data.heap.peak_bytes.max(data.heap.used_bytes);
    data.frames[0].active_iter = Some(IterEvalState {
        target: IterFinishTarget::FeedFormat,
        stack: vec![
            IterFrame {
                iter_id: it_hid,
                reverse: false,
                phase: IterFramePhase::UserIterWait,
            },
            IterFrame {
                iter_id: it_hid,
                reverse: false,
                phase: IterFramePhase::FromFnWaitClosure,
            },
            IterFrame {
                iter_id: it_hid,
                reverse: false,
                phase: IterFramePhase::SuccessorsWaitClosure,
            },
        ],
        pending_value: Some(Some(Value::Heap(dyn_hid))),
    });
    data.frames[0].active_fmt = Some(FormatEvalState {
        finish: FormatFinishTarget::DebugMapEntry {
            builder_hid: dbg_hid,
            key_str: Some("k".to_string()),
            val_v: Value::FmtAlignment(1),
            alternate: true,
            ret_ref: Value::Unit,
            dst: 0,
        },
        stack: vec![
            FmtFrame::Template {
                segments: vec![
                    FormatSegment::Literal("a=".to_string()),
                    FormatSegment::Placeholder {
                        arg_index: 0,
                        spec: FormatSpec {
                            mode: FormatMode::DebugPretty,
                            raw_spec: "#?".to_string(),
                        },
                    },
                ],
                args: vec![(
                    Value::I32(1),
                    FormatSpec {
                        mode: FormatMode::Display,
                        raw_spec: String::new(),
                    },
                )],
                seg_idx: 1,
                waiting_child: true,
                buf: "a=".to_string(),
            },
            FmtFrame::Value {
                val: Value::Heap(dyn_hid),
                spec: FormatSpec {
                    mode: FormatMode::Debug,
                    raw_spec: "?".to_string(),
                },
                apply_outer_pad: true,
                phase: FmtValuePhase::WaitUserFmt { fmt_hid },
            },
            FmtFrame::DebugEntries {
                builder_hid: dbg_hid,
                iter_hid: it_hid,
                is_map: true,
                alternate: true,
                step: 1,
                pending_key: Some("k".to_string()),
                pending_val: Some(Value::I32(5)),
            },
        ],
        last_str: Some("v".to_string()),
        pending_user_ret: Some(Value::Unit),
        pending_iter_item: Some(None),
    });
    data.frames[0].return_target = ReturnTarget::FmtAdvance;

    assert_eq!(encode_v2(&data), Err(SnapError::UnsupportedVersion(VERSION_V2)));
    let encoded_b2 = encode_v3(&data).expect("encode_v3 B2 state");
    let decoded_b2 = decode_latest(&encoded_b2).expect("decode_latest B2 state");
    assert_eq!(decoded_b2.frames[0].active_fmt, data.frames[0].active_fmt);
    assert_eq!(decoded_b2.frames[0].active_iter, data.frames[0].active_iter);
    assert_eq!(decoded_b2.frames[0].return_target, ReturnTarget::FmtAdvance);
}

#[test]
fn b4_v3_snapshot_preserves_rc_weak_refcell_sharing() {
    let src = r#"
use tine_std::prelude::*;
use std::rc::{Rc, Weak};
use std::cell::{RefCell, Cell};

#[derive(Debug)]
struct TreeNode {
    label: String,
    parent: Weak<RefCell<TreeNode>>,
    children: Vec<Rc<RefCell<TreeNode>>>,
    count: Cell<i32>,
}

pub async fn run(cx: Cx) -> Result<()> {
    let root = Rc::new(RefCell::new(TreeNode {
        label: "root".to_string(),
        parent: Weak::new(),
        children: Vec::new(),
        count: Cell::new(1),
    }));
    let child = Rc::new(RefCell::new(TreeNode {
        label: "child".to_string(),
        parent: Rc::downgrade(&root),
        children: Vec::new(),
        count: Cell::new(10),
    }));
    root.borrow_mut().children.push(Rc::clone(&child));
    let root_alias = Rc::clone(&root);

    // Hold a live immutable borrow across the host suspension point to test RefGuard snapshot too
    let held_guard = root_alias.borrow();
    let pre_s = Rc::strong_count(&root);
    let pre_w = Rc::weak_count(&root);
    let child_s = Rc::strong_count(&child);

    let tag = cx.clock.now().await?;

    let eq_alias = Rc::ptr_eq(&root, &root_alias);
    drop(held_guard);

    // Mutate via `root_alias`, observe via `root` and `child`'s `Weak` parent upgrade
    root_alias.borrow_mut().count.set(99 + tag as i32);
    let parent_up = child.borrow().parent.upgrade().unwrap();
    let eq_up = Rc::ptr_eq(&parent_up, &root);
    let observed = parent_up.borrow().count.get();
    println!(
        "{}|{}|{}|{}|{}|{}|{}",
        pre_s,
        pre_w,
        child_s,
        eq_alias,
        eq_up,
        observed,
        root.borrow().label
    );
    Ok(())
}
"#;
    let module = compile_tine(src);
    let mut vm_ref = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    assert!(matches!(vm_ref.run(), VmOutcome::HostCall(_)));

    let v3_bytes = snapshot_vm(&vm_ref).expect("snapshot_vm V3");
    assert_eq!(inspect(&v3_bytes).expect("inspect V3").version, VERSION_V3);
    let data = decode_latest(&v3_bytes).expect("decode_latest V3");
    assert_eq!(encode_v2(&data), Err(SnapError::UnsupportedVersion(VERSION_V2)));

    let mut vm_res = restore_vm(&v3_bytes, module).expect("restore_vm V3");
    let out_ref = vm_ref.resume(Ok(JsonValue::Int(5)));
    let out_res = vm_res.resume(Ok(JsonValue::Int(5)));
    assert_ok_unit(&vm_ref, out_ref);
    assert_ok_unit(&vm_res, out_res);
    assert_eq!(vm_res.stdout, vm_ref.stdout);
    assert_eq!(vm_res.fuel_used, vm_ref.fuel_used);
    assert_eq!(vm_ref.stdout, "2|1|2|true|true|104|root\n");
}

#[test]
fn b5_v3_snapshot_mid_join_all_ten_futures_restore_and_replay() {
    let repo_dir = TempDir::new().expect("temp repo");
    for i in 0..10 {
        fs::write(
            repo_dir.path().join(format!("f{i}.txt")),
            format!("payload-{i}-abc"),
        )
        .unwrap();
    }

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut futs = Vec::new();
    for i in 0..10 {
        let repo = &cx.repo;
        let path = format!("f{i}.txt");
        futs.push(async move {
            let txt = repo.read_to_string(&path).await?;
            let meta = repo.metadata(&path).await?;
            Ok::<String, TineError>(format!("{txt}:{}", meta.len))
        });
    }
    let out = join_all(futs).await;
    let mut parts = Vec::new();
    for r in out {
        parts.push(r?);
    }
    println!("results={}", parts.join("|"));
    Ok(())
}
"#;
    let module = compile_tine(src);
    let fixture = SimFixture {
        id: "b5_snap_10".to_string(),
        category: "snapshot_test".to_string(),
        ..SimFixture::default()
    };
    let host = SimHost::new(repo_dir.path(), fixture).expect("SimHost::new");

    let mut vm_ref = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    let mut outcome = vm_ref.run();
    // Complete first 3 host calls (`f0.txt`, `f1.txt`, `f2.txt` read_to_string) so 3 futures are suspended
    // mid-flight while the 4th host call (`f3.txt`) is awaiting its reply.
    for _ in 0..3 {
        let req = match outcome {
            VmOutcome::HostCall(req) => req,
            other => panic!("expected HostCall, got {other:?}"),
        };
        let reply = host.call(req.to_host_request());
        outcome = vm_ref.resume(reply);
    }
    assert!(
        matches!(outcome, VmOutcome::HostCall(_)),
        "expected 4th HostCall pending, got {outcome:?}"
    );

    // Snapshot while 3 futures are suspended (`Suspended`) and remaining futures are pending/awaiting.
    let v3_bytes = snapshot_vm(&vm_ref).expect("snapshot_vm V3 mid-join");
    assert_eq!(inspect(&v3_bytes).expect("inspect V3").version, VERSION_V3);
    let data = decode_latest(&v3_bytes).expect("decode V3");
    assert!(data.frames[0].active_join.is_some());
    assert_eq!(encode_v2(&data), Err(SnapError::UnsupportedVersion(VERSION_V2)));

    let mut vm_res = restore_vm(&v3_bytes, module.clone()).expect("restore_vm V3");

    // Finish both reference VM and restored VM using the remaining replies from SimHost.
    let mut cur_req = match outcome {
        VmOutcome::HostCall(req) => req,
        _ => unreachable!(),
    };
    let mut total_after = 0usize;
    loop {
        let reply = host.call(cur_req.to_host_request());
        total_after += 1;
        let o_ref = vm_ref.resume(reply.clone());
        let o_res = vm_res.resume(reply);
        match (o_ref, o_res) {
            (VmOutcome::Finished(v1), VmOutcome::Finished(v2)) => {
                assert_ok_unit(&vm_ref, VmOutcome::Finished(v1));
                assert_ok_unit(&vm_res, VmOutcome::Finished(v2));
                break;
            }
            (VmOutcome::HostCall(r1), VmOutcome::HostCall(r2)) => {
                assert_eq!(r1, r2, "divergent HostCallRequest after restore");
                cur_req = r1;
            }
            other => panic!("divergent VM outcomes after restore: {other:?}"),
        }
    }
    // 10 read_to_string + 10 metadata = 20 total host calls; 3 ran before snapshot -> 17 after.
    assert_eq!(total_after, 17);
    assert_eq!(vm_res.stdout, vm_ref.stdout);
    assert_eq!(vm_res.fuel_used, vm_ref.fuel_used);

    // Exact replay from HostCallLog recorded by SimHost.
    let recorded_log = host.take_log();
    assert_eq!(recorded_log.records.len(), 20);
    let replay_host = ReplayHost::new(recorded_log);
    let mut vm_rep = Vm::new(module, false, VmLimits::default()).expect("Vm::new replay");
    let rep_out = vm_rep.run_with_backend(&replay_host);
    assert_ok_unit(&vm_rep, rep_out);
    assert_eq!(vm_rep.stdout, vm_ref.stdout);
    assert!(replay_host.is_exhausted());
}

#[test]
fn b4_task54_v3_snapshot_at_every_step_preserves_live_tree() {
    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("fixtures/task_54_rc_refcell_weak_tree");
    let src = fs::read_to_string(fixture_dir.join("solution.rs")).expect("read task_54 solution");
    let module = compile_tine(&src);
    let sim = SimHost::new(
        fixture_dir.join("repo"),
        SimFixture {
            id: "task_54_snap".to_string(),
            category: "collect_summarize".to_string(),
            ..SimFixture::default()
        },
    )
    .expect("SimHost task_54");

    let mut vm = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    let mut outcome = vm.run();
    let mut steps = 0usize;
    while let VmOutcome::HostCall(req) = outcome {
        steps += 1;
        let bytes = snapshot_vm(&vm).expect("snapshot task_54");
        assert_eq!(inspect(&bytes).expect("inspect").version, VERSION_V3);
        let mut restored = restore_vm(&bytes, module.clone()).expect("restore task_54");
        let reply = sim.call(req.to_host_request());
        outcome = restored.resume(reply);
        vm = restored;
    }
    assert!(steps >= 3, "expected tree.csv, scale.txt, and tree_rollup.json calls");
    assert_ok_unit(&vm, outcome);
    assert_eq!(vm.stdout, "nodes=4 root_total=160 leaf_parent=api\n");
}

#[test]
fn phase2_wot_profile_and_arc_module_survive_v3_snapshot_restore() {
    let src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let t = cx.clock.now().await?;
        let s = cx.repo.read_to_string("secret.txt").await?;
        println!("{t}:{s}");
        Ok(())
    }
    "#;
    let module = Arc::new(compile_tine(src));
    let mut vm = Vm::new_with_profile(
        Arc::clone(&module),
        CapProfile::WOT,
        false,
        VmLimits::default(),
    )
    .expect("Vm::new_with_profile WOT");

    assert!(matches!(vm.run(), VmOutcome::HostCall(ref r) if r.capability == "clock"));
    let snap_bytes = snapshot_vm(&vm).expect("snapshot_vm WOT");
    let snap_data = decode_latest(&snap_bytes).expect("decode_latest WOT");
    match snap_data.caps.get(snap_data.caps.root_cx).expect("root_cx") {
        CapEntry::Cx { repo, .. } => assert_eq!(*repo, CapId::DISABLED),
        other => panic!("expected CapEntry::Cx, got {other:?}"),
    }

    let mut restored = restore_vm(&snap_bytes, Arc::clone(&module)).expect("restore_vm with Arc");
    let out = restored.resume(Ok(JsonValue::Int(42)));
    assert!(
        matches!(
            &out,
            VmOutcome::Error(VmError::InvalidBytecode(msg))
                if msg.contains("cx.repo") && msg.contains("disabled")
        ),
        "expected disabled cx.repo error after restore, got {out:?}"
    );
}

#[test]
fn replay_jsonl_provenance_header_roundtrip_and_vm_replay() {
    let (repo_dir, fixture) = make_multi_step_repo();
    let module = compile_tine(MULTI_STEP_SRC);

    let sim_host = SimHost::new(repo_dir.path(), fixture).expect("SimHost");
    let mut vm_live = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    let live_out = vm_live.run_with_backend(&sim_host);
    assert_ok_unit(&vm_live, live_out);

    let log: HostCallLog = sim_host.take_log();
    let header = ReplayLogHeader {
        kind: REPLAY_HEADER_KIND.to_string(),
        version: REPLAY_HEADER_VERSION,
        tine_version: env!("CARGO_PKG_VERSION").to_string(),
        source_hash: format!("blake3:{}", blake3::hash(MULTI_STEP_SRC.as_bytes()).to_hex()),
        bytecode_hash: module.blake3_hash(),
        profile: "all".to_string(),
        allow_exec: false,
    };

    let headered_jsonl =
        write_replay_jsonl_with_header(&header, &log).expect("write_replay_jsonl_with_header");
    assert_eq!(headered_jsonl.lines().count(), 1 + log.records.len());

    let (parsed_header, parsed_log) =
        read_replay_jsonl_with_header(&headered_jsonl).expect("read_replay_jsonl_with_header");
    assert_eq!(parsed_header, Some(header.clone()));
    assert_eq!(parsed_log, log);

    // Existing `read_replay_jsonl` and `ReplaySession::from_jsonl` handle headered logs seamlessly
    let compat_log = read_replay_jsonl(&headered_jsonl).expect("read_replay_jsonl on headered");
    assert_eq!(compat_log, log);

    let (sess_hdr, session) =
        ReplaySession::from_jsonl_with_header(&headered_jsonl).expect("from_jsonl_with_header");
    assert_eq!(sess_hdr, Some(header));
    let mut vm_replay = Vm::new(module, false, VmLimits::default()).expect("Vm::new replay");
    let replay_out = session.run_vm(&mut vm_replay).expect("run_vm");
    assert_ok_unit(&vm_replay, replay_out);
    assert!(session.is_exhausted());
    assert_eq!(vm_replay.stdout, vm_live.stdout);
    assert_eq!(vm_replay.fuel_used, vm_live.fuel_used);
}

#[test]
fn set_algebra_mid_loop_survives_v3_snapshot_and_restore() {
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut ha: HashSet<i32> = HashSet::new();
    for x in [30, 10, 20, 40] {
        ha.insert(x);
    }
    let mut hb: HashSet<i32> = HashSet::new();
    for x in [20, 50, 10, 60] {
        hb.insert(x);
    }

    let mut ba: BTreeSet<i32> = BTreeSet::new();
    for x in [30, 10, 20, 40] {
        ba.insert(x);
    }
    let mut bb: BTreeSet<i32> = BTreeSet::new();
    for x in [20, 50, 10, 60] {
        bb.insert(x);
    }

    let mut out_hu: Vec<i32> = Vec::new();
    for x in ha.union(&hb).copied() {
        let t = cx.clock.now().await?;
        out_hu.push(x + (t as i32));
    }

    let mut out_hi: Vec<i32> = Vec::new();
    for x in ha.intersection(&hb).copied() {
        let t = cx.clock.now().await?;
        out_hi.push(x + (t as i32));
    }

    let mut out_hd: Vec<i32> = Vec::new();
    for x in ha.difference(&hb).copied() {
        let t = cx.clock.now().await?;
        out_hd.push(x + (t as i32));
    }

    let mut out_hs: Vec<i32> = Vec::new();
    for x in ha.symmetric_difference(&hb).copied() {
        let t = cx.clock.now().await?;
        out_hs.push(x + (t as i32));
    }

    let mut out_bu: Vec<i32> = Vec::new();
    for x in ba.union(&bb).copied() {
        let t = cx.clock.now().await?;
        out_bu.push(x + (t as i32));
    }

    let mut out_bs: Vec<i32> = Vec::new();
    for x in ba.symmetric_difference(&bb).copied() {
        let t = cx.clock.now().await?;
        out_bs.push(x + (t as i32));
    }

    println!(
        "hu={out_hu:?}|hi={out_hi:?}|hd={out_hd:?}|hs={out_hs:?}|bu={out_bu:?}|bs={out_bs:?}"
    );
    Ok(())
}
"#;
    let module = Arc::new(compile_tine(src));

    // Uninterrupted run
    let mut vm_plain = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let mut clock_plain = 100i64;
    let mut out_plain = vm_plain.run();
    while let VmOutcome::HostCall(_) = out_plain {
        let reply = Ok(JsonValue::Int(clock_plain));
        clock_plain += 1;
        out_plain = vm_plain.resume(reply);
    }
    assert_ok_unit(&vm_plain, out_plain);

    // Snapshot & restore after EVERY single host call mid-iteration across all 4 ops
    let mut vm = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let mut clock_snap = 100i64;
    let mut snap_count = 0usize;
    let mut out = vm.run();
    while let VmOutcome::HostCall(_) = out {
        snap_count += 1;
        let bytes = snapshot_vm(&vm).expect("snapshot set algebra mid-loop");
        assert_eq!(inspect(&bytes).expect("inspect").version, VERSION_V3);
        let mut restored = restore_vm(&bytes, Arc::clone(&module)).expect("restore V3");
        let reply = Ok(JsonValue::Int(clock_snap));
        clock_snap += 1;
        out = restored.resume(reply);
        vm = restored;
    }
    assert!(snap_count >= 20, "expected >= 20 mid-loop snapshots, got {snap_count}");
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, vm_plain.stdout);
    assert_eq!(vm.fuel_used, vm_plain.fuel_used);
}

#[test]
fn box_dyn_fn_mid_loop_survives_v3_snapshot_and_restore() {
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut fns: Vec<Box<dyn Fn(i64) -> i64>> = vec![
        Box::new(|x| x + 10),
        Box::new(|x| x * 3),
    ];
    let offset = 7i64;
    fns.push(Box::new(move |x| x + offset));

    let mut acc = 100i64;
    let mut counter: Box<dyn FnMut() -> i64> = Box::new(move || {
        acc += 5;
        acc
    });

    let mut sum = 0i64;
    let mut step = 0i64;
    while step < 6 {
        let tick = cx.clock.now().await?;
        let f_idx = (step as usize) % fns.len();
        let val = fns[f_idx](step);
        let c = counter();
        sum += val + c + ((tick % 10) as i64);
        println!("step={step} tick={tick} val={val} c={c} sum={sum}");
        step += 1;
    }
    println!("final={sum}");
    Ok(())
}
"#;

    let module = Arc::new(compile_tine(src));

    // Plain uninterrupted run for exact stdout + fuel comparison
    let mut vm_plain = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let mut clock = 1000i64;
    let mut plain_out = vm_plain.run();
    while let VmOutcome::HostCall(_) = plain_out {
        clock += 7;
        plain_out = vm_plain.resume(Ok(JsonValue::Int(clock)));
    }
    assert_ok_unit(&vm_plain, plain_out);

    // Snapshot & restore after every HostCall across VERSION_V3
    let mut vm = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let mut clock2 = 1000i64;
    let mut snap_count = 0usize;
    let mut out = vm.run();
    while let VmOutcome::HostCall(_) = out {
        let bytes = snapshot_vm(&vm).expect("snapshot mid box<dyn Fn>");
        let meta = inspect(&bytes).expect("inspect V3 snapshot");
        assert_eq!(meta.version, VERSION_V3);
        vm = restore_vm(&bytes, Arc::clone(&module)).expect("restore mid box<dyn Fn>");
        snap_count += 1;
        clock2 += 7;
        out = vm.resume(Ok(JsonValue::Int(clock2)));
    }

    assert_eq!(snap_count, 6);
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, vm_plain.stdout);
    assert_eq!(vm.fuel_used, vm_plain.fuel_used);
}

