#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value as JsonValue, json};
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_host::{FrameCodec, PROTOCOL_NAME, PROTOCOL_VERSION};
use tine_snap::{encode_v1, restore_vm};
use tine_std::json::Value as TineJsonValue;
use tine_vm::{Vm, VmLimits, VmOutcome, VmSnapshotData};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("tine_cli_e2e_{label}_{pid}_{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Self { path: candidate },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create test dir {}: {err}", candidate.display()),
            }
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn tine_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tine")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn run_tine(args: &[&str]) -> Output {
    Command::new(tine_bin())
        .args(args)
        .output()
        .expect("failed to execute tine binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&src_path, &dst_path);
        } else {
            fs::copy(&src_path, &dst_path).unwrap();
        }
    }
}

#[test]
fn cli_check_valid_json_invalid_lint_only_no_entrypoint_and_lib_dir() {
    let ws = workspace_root();
    let sol = ws.join("fixtures/task_01_sql_audit/solution.rs");
    let sol_str = sol.to_str().unwrap();

    // 1. Valid fixture solution -> exit 0
    let ok_out = run_tine(&["check", sol_str]);
    assert!(
        ok_out.status.success(),
        "expected exit 0, stderr: {}",
        stderr_str(&ok_out)
    );
    assert!(stdout_str(&ok_out).contains("blake3:"));

    // 2. Valid fixture solution with --json -> { ok: true, diagnostics: [], bytecode_hash: "blake3:..." }
    let json_out = run_tine(&["check", sol_str, "--json"]);
    assert!(json_out.status.success());
    let parsed: JsonValue = serde_json::from_str(&stdout_str(&json_out)).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["diagnostics"].as_array().unwrap().len(), 0);
    assert!(
        parsed["bytecode_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );

    // 3. Invalid `unsafe` program -> exit 1 with T0001 on stderr and in --json
    let tmp = TestDir::new("check");
    let unsafe_file = tmp.path().join("bad_unsafe.rs");
    fs::write(
        &unsafe_file,
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { unsafe { let _x = 1; } Ok(()) }\n",
    )
    .unwrap();
    let unsafe_str = unsafe_file.to_str().unwrap();

    let bad_out = run_tine(&["check", unsafe_str]);
    assert_eq!(bad_out.status.code(), Some(1));
    let bad_err = stderr_str(&bad_out);
    assert!(bad_err.contains("T0001"), "stderr was:\n{bad_err}");

    let bad_json = run_tine(&["check", unsafe_str, "--json"]);
    assert_eq!(bad_json.status.code(), Some(1));
    let bad_parsed: JsonValue = serde_json::from_str(&stdout_str(&bad_json)).unwrap();
    assert_eq!(bad_parsed["ok"], false);
    assert!(bad_parsed["bytecode_hash"].is_null());
    let diags = bad_parsed["diagnostics"].as_array().unwrap();
    assert!(diags.iter().any(|d| d["code"] == "T0001"));

    // 4. --lint-only skips typechecking (type error passes lint, unsafe fails lint)
    let type_err_file = tmp.path().join("type_err.rs");
    fs::write(
        &type_err_file,
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { let x: i64 = \"bad\"; Ok(()) }\n",
    )
    .unwrap();
    let type_err_str = type_err_file.to_str().unwrap();
    assert_eq!(run_tine(&["check", type_err_str]).status.code(), Some(1));
    assert!(run_tine(&["check", type_err_str, "--lint-only"]).status.success());
    assert_eq!(
        run_tine(&["check", unsafe_str, "--lint-only"]).status.code(),
        Some(1)
    );

    // 5. --no-entrypoint allows library module without `run`
    let lib_dir = tmp.path().join("libs");
    fs::create_dir_all(&lib_dir).unwrap();
    let helper_file = lib_dir.join("helper.rs");
    fs::write(
        &helper_file,
        "pub fn double_add(a: i64, b: i64) -> i64 { (a + b) * 2 }\n",
    )
    .unwrap();
    let helper_str = helper_file.to_str().unwrap();
    assert_eq!(run_tine(&["check", helper_str]).status.code(), Some(1));
    assert!(
        run_tine(&["check", helper_str, "--no-entrypoint"])
            .status
            .success()
    );

    // 6. --lib-dir resolves `lib::helper`
    let main_with_lib = tmp.path().join("main_lib.rs");
    fs::write(
        &main_with_lib,
        "use tine_std::prelude::*;\nuse lib::helper::double_add;\npub async fn run(_cx: Cx) -> Result<()> {\n    println!(\"{}\", double_add(10, 11));\n    Ok(())\n}\n",
    )
    .unwrap();
    let main_str = main_with_lib.to_str().unwrap();
    let lib_dir_str = lib_dir.to_str().unwrap();
    assert_eq!(run_tine(&["check", main_str]).status.code(), Some(1));
    assert!(
        run_tine(&["check", main_str, "--lib-dir", lib_dir_str])
            .status
            .success()
    );
}

#[test]
fn cli_run_and_replay_with_record_work_and_oracle() {
    let ws = workspace_root();
    let fixture_dir = ws.join("fixtures/task_01_sql_audit");
    let solution = fixture_dir.join("solution.rs");
    let tmp = TestDir::new("run_replay");
    let log_path = tmp.path().join("calls.jsonl");
    let work_out = tmp.path().join("work_out");

    // 1. `tine run` with --fixture, --record, --work, --verbose
    let run_out = run_tine(&[
        "run",
        solution.to_str().unwrap(),
        "--fixture",
        fixture_dir.to_str().unwrap(),
        "--record",
        log_path.to_str().unwrap(),
        "--work",
        work_out.to_str().unwrap(),
        "--verbose",
    ]);
    assert!(
        run_out.status.success(),
        "tine run failed, stderr:\n{}",
        stderr_str(&run_out)
    );
    let out_txt = stdout_str(&run_out);
    assert!(
        out_txt.contains("2 of 4 modules flagged"),
        "unexpected stdout: {out_txt:?}"
    );
    let err_txt = stderr_str(&run_out);
    assert!(err_txt.contains("fuel="), "missing fuel metrics: {err_txt}");
    assert!(
        err_txt.contains("peak_memory_bytes="),
        "missing memory metrics: {err_txt}"
    );
    assert!(log_path.is_file(), "replay log should be created");
    let summary_path = work_out.join("audit_summary.txt");
    assert!(summary_path.is_file(), "work output file should exist");
    let summary = fs::read_to_string(&summary_path).unwrap();
    assert!(summary.contains("FLAGGED src/orders.rs"));

    // 2. `tine replay` without --oracle
    let replay_out = run_tine(&[
        "replay",
        solution.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--verbose",
    ]);
    assert!(
        replay_out.status.success(),
        "tine replay failed, stderr:\n{}",
        stderr_str(&replay_out)
    );
    assert_eq!(stdout_str(&replay_out), out_txt);

    // 3. `tine replay --oracle` verifies bit-exact parity against rustc
    let oracle_replay = run_tine(&[
        "replay",
        solution.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--oracle",
    ]);
    assert!(
        oracle_replay.status.success(),
        "tine replay --oracle failed, stderr:\n{}",
        stderr_str(&oracle_replay)
    );
    assert_eq!(stdout_str(&oracle_replay), out_txt);
    assert!(stderr_str(&oracle_replay).contains("oracle parity: OK"));

    // 4. `tine run` with --lib-dir and tight --fuel limit rejection
    let lib_dir = tmp.path().join("libs");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::write(
        lib_dir.join("math.rs"),
        "pub fn sum_to(n: i64) -> i64 { let mut s = 0; let mut i = 0; while i < n { s += i; i += 1; } s }\n",
    )
    .unwrap();
    let lib_prog = tmp.path().join("lib_prog.rs");
    fs::write(
        &lib_prog,
        "use tine_std::prelude::*;\nuse lib::math::sum_to;\npub async fn run(_cx: Cx) -> Result<()> { println!(\"{}\", sum_to(50)); Ok(()) }\n",
    )
    .unwrap();
    let lib_log = tmp.path().join("lib.jsonl");
    let lib_run = run_tine(&[
        "run",
        lib_prog.to_str().unwrap(),
        "--lib-dir",
        lib_dir.to_str().unwrap(),
        "--record",
        lib_log.to_str().unwrap(),
    ]);
    assert!(lib_run.status.success(), "stderr: {}", stderr_str(&lib_run));
    assert_eq!(stdout_str(&lib_run), "1225\n");

    let lib_replay = run_tine(&[
        "replay",
        lib_prog.to_str().unwrap(),
        "--lib-dir",
        lib_dir.to_str().unwrap(),
        "--log",
        lib_log.to_str().unwrap(),
    ]);
    assert!(lib_replay.status.success());
    assert_eq!(stdout_str(&lib_replay), "1225\n");

    let low_fuel = run_tine(&[
        "run",
        lib_prog.to_str().unwrap(),
        "--lib-dir",
        lib_dir.to_str().unwrap(),
        "--fuel",
        "10",
    ]);
    assert_eq!(low_fuel.status.code(), Some(1));
    assert!(stderr_str(&low_fuel).contains("fuel limit exceeded"));
}

#[test]
fn cli_snap_inspect_migrate_v1_sign_and_verify() {
    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    println!("clock={t}");
    Ok(())
}
"#;
    let checked = check_source(
        src,
        CheckOptions {
            require_entrypoint: true,
        },
    );
    assert!(!checked.has_errors(), "{}", checked.render("snap.rs"));
    let module = compile_program(&checked.program).unwrap();
    let fn_count = module.functions.len();
    let expected_hash = module.blake3_hash();

    let mut vm = Vm::new(module.clone(), false, VmLimits::default()).unwrap();
    let outcome = vm.run();
    assert!(matches!(outcome, VmOutcome::HostCall(_)));

    let data = VmSnapshotData::from_vm(&vm);
    let v1_bytes = encode_v1(&data).unwrap();

    let tmp = TestDir::new("snap");
    let v1_path = tmp.path().join("state.v1.snap");
    let v2_path = tmp.path().join("state.v2.snap");
    fs::write(&v1_path, &v1_bytes).unwrap();

    // 1. `snap inspect` on V1 snapshot (text)
    let ins_v1 = run_tine(&["snap", "inspect", v1_path.to_str().unwrap()]);
    assert!(
        ins_v1.status.success(),
        "inspect v1 failed: {}",
        stderr_str(&ins_v1)
    );
    let ins_txt = stdout_str(&ins_v1);
    assert!(ins_txt.contains("version: 1"));
    assert!(ins_txt.contains(&expected_hash));
    assert!(ins_txt.contains("hasher_id:"));
    assert!(ins_txt.contains("fuel_used:"));
    assert!(ins_txt.contains("host_calls_used: 1"));
    assert!(ins_txt.contains("frame_count: 1"));
    assert!(ins_txt.contains("pending_host_call: clock.now"));

    // 2. `snap migrate` V1 -> V3 (latest)
    let fn_count_str = fn_count.to_string();
    let mig_out = run_tine(&[
        "snap",
        "migrate",
        v1_path.to_str().unwrap(),
        v2_path.to_str().unwrap(),
        "--fn-count",
        &fn_count_str,
    ]);
    assert!(
        mig_out.status.success(),
        "migrate failed: {}",
        stderr_str(&mig_out)
    );
    assert!(v2_path.is_file());

    // 3. `snap inspect --json` on migrated V3 snapshot
    let ins_v2 = run_tine(&["snap", "inspect", v2_path.to_str().unwrap(), "--json"]);
    assert!(ins_v2.status.success());
    let v2_meta: JsonValue = serde_json::from_str(&stdout_str(&ins_v2)).unwrap();
    assert_eq!(v2_meta["version"], 3);
    assert_eq!(v2_meta["bytecode_hash"], expected_hash);
    assert_eq!(v2_meta["host_calls_used"], 1);
    assert_eq!(v2_meta["frame_count"], 1);
    assert_eq!(v2_meta["pending_host_call"]["capability"], "clock");
    assert_eq!(v2_meta["pending_host_call"]["method"], "now");

    // Verify migrated V2 bytes restore into VM and run to completion
    let v2_bytes = fs::read(&v2_path).unwrap();
    let mut restored_vm = restore_vm(&v2_bytes, module).unwrap();
    let final_outcome = restored_vm.resume(Ok(TineJsonValue::Int(9876)));
    assert!(matches!(final_outcome, VmOutcome::Finished(_)));
    assert_eq!(restored_vm.stdout, "clock=9876\n");

    // 4. `snap sign` & `snap verify`
    let key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let sign_out = run_tine(&["snap", "sign", v2_path.to_str().unwrap(), "--key-hex", key_hex]);
    assert!(
        sign_out.status.success(),
        "sign failed: {}",
        stderr_str(&sign_out)
    );
    let tag = stdout_str(&sign_out).trim().to_string();
    assert!(tag.starts_with("hmac-sha256:"), "unexpected tag: {tag}");
    assert_eq!(tag.len(), "hmac-sha256:".len() + 64);

    let verify_ok = run_tine(&[
        "snap",
        "verify",
        v2_path.to_str().unwrap(),
        "--key-hex",
        key_hex,
        "--tag",
        &tag,
    ]);
    assert!(
        verify_ok.status.success(),
        "verify failed: {}",
        stderr_str(&verify_ok)
    );

    let wrong_tag = format!("{}0", &tag[..tag.len() - 1]);
    let wrong_tag = if wrong_tag == tag {
        format!("{}1", &tag[..tag.len() - 1])
    } else {
        wrong_tag
    };
    let verify_bad = run_tine(&[
        "snap",
        "verify",
        v2_path.to_str().unwrap(),
        "--key-hex",
        key_hex,
        "--tag",
        &wrong_tag,
    ]);
    assert_eq!(verify_bad.status.code(), Some(1));
}

#[test]
fn cli_ifgen_check_and_write() {
    let ws = workspace_root();

    // 1. Live workspace must be up to date
    let check_ok = run_tine(&["ifgen", "--workspace", ws.to_str().unwrap(), "--check"]);
    assert!(
        check_ok.status.success(),
        "ifgen --check failed:\n{}",
        stderr_str(&check_ok)
    );

    // 2. Temp workspace copy: stale artifact -> --check exits 1, --write fixes it -> --check exits 0
    let tmp = TestDir::new("ifgen");
    let fake_ws = tmp.path();
    fs::create_dir_all(fake_ws.join("tine_std/src")).unwrap();
    fs::create_dir_all(fake_ws.join("tine_check/src")).unwrap();
    fs::create_dir_all(fake_ws.join("docs/generated")).unwrap();
    fs::copy(
        ws.join("tine_std/src/cx.rs"),
        fake_ws.join("tine_std/src/cx.rs"),
    )
    .unwrap();
    fs::write(fake_ws.join("tine_check/src/generated_caps.rs"), "// stale\n").unwrap();

    let stale_check = run_tine(&["ifgen", "--workspace", fake_ws.to_str().unwrap(), "--check"]);
    assert_eq!(stale_check.status.code(), Some(1));

    let write_out = run_tine(&["ifgen", "--workspace", fake_ws.to_str().unwrap(), "--write"]);
    assert!(
        write_out.status.success(),
        "ifgen --write failed: {}",
        stderr_str(&write_out)
    );

    let recheck = run_tine(&["ifgen", "--workspace", fake_ws.to_str().unwrap(), "--check"]);
    assert!(
        recheck.status.success(),
        "ifgen recheck failed: {}",
        stderr_str(&recheck)
    );
}

#[test]
fn cli_oracle_on_fixture_and_log() {
    let ws = workspace_root();
    let fixture_dir = ws.join("fixtures/task_01_sql_audit");
    let solution = fixture_dir.join("solution.rs");

    let sim_out = run_tine(&[
        "oracle",
        solution.to_str().unwrap(),
        "--fixture",
        fixture_dir.to_str().unwrap(),
    ]);
    assert!(
        sim_out.status.success(),
        "oracle --fixture failed:\n{}",
        stderr_str(&sim_out)
    );
    let out_txt = stdout_str(&sim_out);
    assert!(out_txt.contains("parity: OK"));
    assert!(out_txt.contains("2 of 4 modules flagged"));

    // Also test `tine oracle --log` with a recorded log
    let tmp = TestDir::new("oracle_log");
    let log_path = tmp.path().join("oracle.jsonl");
    let rec = run_tine(&[
        "run",
        solution.to_str().unwrap(),
        "--fixture",
        fixture_dir.to_str().unwrap(),
        "--record",
        log_path.to_str().unwrap(),
    ]);
    assert!(rec.status.success());

    let log_out = run_tine(&[
        "oracle",
        solution.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        log_out.status.success(),
        "oracle --log failed:\n{}",
        stderr_str(&log_out)
    );
    let parsed: JsonValue = serde_json::from_str(&stdout_str(&log_out)).unwrap();
    assert_eq!(parsed["parity"], true);
    assert_eq!(parsed["outcome"], "Ok");
}

#[test]
fn cli_bench_on_fixture_dir_writes_reports() {
    let ws = workspace_root();
    let tmp = TestDir::new("bench");
    let suite_dir = tmp.path().join("fixtures");
    copy_dir_all(
        &ws.join("fixtures/task_01_sql_audit"),
        &suite_dir.join("task_01_sql_audit"),
    );

    let md_out = tmp.path().join("report.md");
    let json_out = tmp.path().join("report.json");

    let bench_out = run_tine(&[
        "bench",
        "--fixtures",
        suite_dir.to_str().unwrap(),
        "--skip-rustc",
        "--out",
        md_out.to_str().unwrap(),
        "--json-out",
        json_out.to_str().unwrap(),
    ]);
    assert!(
        bench_out.status.success(),
        "tine bench failed:\n{}",
        stderr_str(&bench_out)
    );
    let stdout_md = stdout_str(&bench_out);
    assert!(stdout_md.contains("## Runner Summary"));
    assert!(stdout_md.contains("task_01_sql_audit"));

    let written_md = fs::read_to_string(&md_out).unwrap();
    assert_eq!(written_md, stdout_md);

    let written_json: JsonValue = serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    assert_eq!(written_json["total_tasks"], 1);
    assert_eq!(written_json["include_rustc"], false);
}

#[test]
fn cli_serve_framed_protocol_over_stdio_pipes() {
    let ws = workspace_root();
    let fixture_dir = ws.join("fixtures/task_01_sql_audit");
    let repo_dir = fixture_dir.join("repo");
    let source = fs::read_to_string(fixture_dir.join("solution.rs")).unwrap();

    let tmp = TestDir::new("serve");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir).unwrap();

    let mut child = Command::new(tine_bin())
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tine serve");

    let child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut writer = BufWriter::new(child_stdin);
    let mut reader = BufReader::new(child_stdout);
    let codec = FrameCodec::default();

    // 1. Handshake: send `hello` -> assert `welcome`
    codec
        .write_frame(
            &mut writer,
            &json!({"op": "hello", "vsn": PROTOCOL_VERSION}),
            &[],
        )
        .unwrap();
    let welcome = codec.read_frame(&mut reader).unwrap();
    assert_eq!(welcome.op(), Some("welcome"));
    assert_eq!(welcome.header["vsn"], PROTOCOL_VERSION);
    assert_eq!(welcome.header["protocol"], PROTOCOL_NAME);

    // 2. `check` -> assert `checked`
    codec
        .write_frame(
            &mut writer,
            &json!({"op": "check", "id": "chk-e2e", "source": source}),
            &[],
        )
        .unwrap();
    let checked = codec.read_frame(&mut reader).unwrap();
    assert_eq!(checked.op(), Some("checked"));
    assert_eq!(checked.header["id"], "chk-e2e");
    assert_eq!(checked.header["ok"], true);
    assert!(
        checked.header["bytecode_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );

    // 3. `start` -> drive `agents.spawn` + `agents.join_all` via `resume` -> assert `done`
    codec
        .write_frame(
            &mut writer,
            &json!({
                "op": "start",
                "session_id": "sess-e2e",
                "source": source,
                "grant": {
                    "repo_dir": repo_dir,
                    "work_dir": work_dir,
                    "allow_exec": false
                },
                "limits": {},
                "clock_seed": 1_700_000_000_000u64,
                "rand_seed": 42u64
            }),
            &[],
        )
        .unwrap();

    let mut spawn_prompts: Vec<(String, String)> = Vec::new();
    let mut saw_spawn = false;
    let done_frame = loop {
        let frame = codec.read_frame(&mut reader).unwrap();
        match frame.op() {
            Some("host_call") => {
                assert_eq!(frame.header["session_id"], "sess-e2e");
                let cap = frame.header["capability"].as_str().unwrap();
                let method = frame.header["method"].as_str().unwrap();
                let reply = match (cap, method) {
                    ("agents", "spawn") => {
                        saw_spawn = true;
                        let prompt = frame.header["args"]["prompt"].as_str().unwrap().to_string();
                        let id = format!("agent-{}", spawn_prompts.len() + 1);
                        spawn_prompts.push((id.clone(), prompt));
                        json!({"ok": true, "value": {"id": id}})
                    }
                    ("agents", "join_all") => {
                        let ids = frame.header["args"]["ids"].as_array().unwrap();
                        let mut reports = Vec::with_capacity(ids.len());
                        for id_val in ids {
                            let id = id_val.as_str().unwrap();
                            let prompt = &spawn_prompts
                                .iter()
                                .find(|(aid, _)| aid == id)
                                .unwrap()
                                .1;
                            let flagged = prompt.contains("billing") || prompt.contains("orders");
                            let summary = if flagged {
                                "unsafe SQL detected"
                            } else {
                                "parameterized SQL"
                            };
                            reports.push(json!({
                                "ok": true,
                                "report": {
                                    "found": flagged,
                                    "summary": summary,
                                    "text": prompt,
                                    "status": "ok",
                                    "ok": true,
                                    "data": null
                                }
                            }));
                        }
                        json!({"ok": true, "value": reports})
                    }
                    other => panic!("unexpected brain host_call: {other:?}"),
                };
                codec
                    .write_frame(
                        &mut writer,
                        &json!({
                            "op": "resume",
                            "session_id": "sess-e2e",
                            "reply": reply
                        }),
                        &[],
                    )
                    .unwrap();
            }
            Some("done") => break frame,
            other => panic!("unexpected frame op {other:?}: {}", frame.header),
        }
    };

    assert!(saw_spawn, "expected at least one agents.spawn host_call");
    assert_eq!(done_frame.header["session_id"], "sess-e2e");
    let stdout = done_frame.header["stdout"].as_str().unwrap();
    assert!(stdout.contains("2 of 4 modules flagged"));
    assert!(work_dir.join("audit_summary.txt").is_file());

    drop(writer);
    drop(reader);
    let status = child.wait().unwrap();
    assert!(status.success(), "tine serve exited with {status}");
}

#[test]
fn cli_serve_with_lib_dir_preloads_modules() {
    let tmp = TestDir::new("serve_lib");
    let lib_dir = tmp.path().join("libs");
    fs::create_dir_all(&lib_dir).unwrap();
    fs::write(
        lib_dir.join("helper.rs"),
        "pub fn triple(x: i64) -> i64 { x * 3 }\n",
    )
    .unwrap();

    let source = r#"
use tine_std::prelude::*;
use lib::helper::triple;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("val={}", triple(14));
    Ok(())
}
"#;

    let mut child = Command::new(tine_bin())
        .args(["serve", "--lib-dir", lib_dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tine serve --lib-dir");

    let child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut writer = BufWriter::new(child_stdin);
    let mut reader = BufReader::new(child_stdout);
    let codec = FrameCodec::default();

    codec.client_handshake(&mut reader, &mut writer).unwrap();
    codec
        .write_frame(
            &mut writer,
            &json!({
                "op": "start",
                "session_id": "lib-sess",
                "source": source,
                "grant": {},
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let done = codec.read_frame(&mut reader).unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "val=42\n");

    drop(writer);
    drop(reader);
    assert!(child.wait().unwrap().success());
}

#[test]
fn cli_run_repo_mem_limit_exec_and_error_metrics() {
    let tmp = TestDir::new("run_edges");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("msg.txt"), "hello-repo").unwrap();

    // 1. Explicit `--repo` without `--fixture`
    let prog = tmp.path().join("read_repo.rs");
    fs::write(
        &prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let s = cx.repo.read_to_string("msg.txt").await?;
    println!("{s}");
    Ok(())
}
"#,
    )
    .unwrap();
    let repo_run = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--repo",
        repo_dir.to_str().unwrap(),
    ]);
    assert!(repo_run.status.success());
    assert_eq!(stdout_str(&repo_run), "hello-repo\n");

    // 2. Tight `--mem` limit causes exit 1 and prints VM metrics even without --verbose
    let alloc_prog = tmp.path().join("alloc.rs");
    fs::write(
        &alloc_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut v = Vec::new();
    let mut i = 0i64;
    while i < 5000 {
        v.push(i);
        i += 1;
    }
    println!("{}", v.len());
    Ok(())
}
"#,
    )
    .unwrap();
    let mem_run = run_tine(&["run", alloc_prog.to_str().unwrap(), "--mem", "256"]);
    assert_eq!(mem_run.status.code(), Some(1));
    let mem_err = stderr_str(&mem_run);
    assert!(mem_err.contains("memory limit exceeded"), "stderr: {mem_err}");
    assert!(mem_err.contains("fuel="), "stderr: {mem_err}");
    assert!(mem_err.contains("peak_memory_bytes="), "stderr: {mem_err}");

    // 3. `--allow-exec` vs default denied exec
    let exec_fx_dir = tmp.path().join("exec_fx");
    fs::create_dir_all(exec_fx_dir.join("repo")).unwrap();
    fs::write(
        exec_fx_dir.join("fixture.json"),
        serde_json::to_string_pretty(&json!({
            "id": "exec_test",
            "allow_exec": false,
            "exec": [{"cmd_contains": "echo", "exit_code": 0, "stdout": "ok-exec\n", "stderr": ""}]
        }))
        .unwrap(),
    )
    .unwrap();
    let exec_prog = tmp.path().join("exec_prog.rs");
    fs::write(
        &exec_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let res = cx.exec.run("echo hi", 5).await?;
    print!("{}", res.stdout);
    Ok(())
}
"#,
    )
    .unwrap();

    let denied_exec = run_tine(&[
        "run",
        exec_prog.to_str().unwrap(),
        "--fixture",
        exec_fx_dir.to_str().unwrap(),
    ]);
    assert_eq!(denied_exec.status.code(), Some(1));
    assert!(stderr_str(&denied_exec).contains("PermissionDenied"));

    let allowed_exec = run_tine(&[
        "run",
        exec_prog.to_str().unwrap(),
        "--fixture",
        exec_fx_dir.to_str().unwrap(),
        "--allow-exec",
    ]);
    assert!(
        allowed_exec.status.success(),
        "stderr: {}",
        stderr_str(&allowed_exec)
    );
    assert_eq!(stdout_str(&allowed_exec), "ok-exec\n");
}

#[test]
fn cli_replay_rejects_mismatched_log_and_snap_verify_rejects_tamper() {
    let tmp = TestDir::new("tamper");
    let prog = tmp.path().join("prog.rs");
    fs::write(
        &prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    println!("t={t}");
    Ok(())
}
"#,
    )
    .unwrap();
    let log_path = tmp.path().join("bad.jsonl");
    fs::write(
        &log_path,
        "{\"capability\":\"rand\",\"method\":\"u64\",\"args\":{},\"result\":{\"Ok\":\"1\"}}\n",
    )
    .unwrap();

    let bad_replay = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
    ]);
    assert_eq!(bad_replay.status.code(), Some(1));
    assert!(stderr_str(&bad_replay).contains("replay"));

    // Snapshot file tampering fails `snap verify`
    let checked = check_source(
        &fs::read_to_string(&prog).unwrap(),
        CheckOptions {
            require_entrypoint: true,
        },
    );
    let module = compile_program(&checked.program).unwrap();
    let mut vm = Vm::new(module, false, VmLimits::default()).unwrap();
    assert!(matches!(vm.run(), VmOutcome::HostCall(_)));
    let snap_bytes = tine_snap::snapshot_vm(&vm).unwrap();
    let snap_path = tmp.path().join("s.snap");
    fs::write(&snap_path, &snap_bytes).unwrap();

    let key_hex = "deadbeefcafebabe";
    let sign_out = run_tine(&["snap", "sign", snap_path.to_str().unwrap(), "--key-hex", key_hex]);
    assert!(sign_out.status.success());
    let tag = stdout_str(&sign_out).trim().to_string();

    let mut tampered = snap_bytes;
    tampered[0] ^= 0x01;
    fs::write(&snap_path, &tampered).unwrap();
    let verify_tampered = run_tine(&[
        "snap",
        "verify",
        snap_path.to_str().unwrap(),
        "--key-hex",
        key_hex,
        "--tag",
        &tag,
    ]);
    assert_eq!(verify_tampered.status.code(), Some(1));
}

#[test]
fn cli_oracle_standalone_and_bench_strict_failure_exit_code() {
    let tmp = TestDir::new("oracle_bench_edges");

    // 1. Standalone `tine oracle` (neither --fixture nor --log)
    let standalone = tmp.path().join("standalone.rs");
    fs::write(
        &standalone,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    let r = cx.rand.range(1, 100).await?;
    println!("t={t} r={r}");
    Ok(())
}
"#,
    )
    .unwrap();
    let oracle_out = run_tine(&["oracle", standalone.to_str().unwrap()]);
    assert!(
        oracle_out.status.success(),
        "standalone oracle failed: {}",
        stderr_str(&oracle_out)
    );
    assert!(stdout_str(&oracle_out).contains("parity: OK"));

    // 2. Failing task in `tine bench`: non-strict exits 0 with warning, `--strict` exits 1
    let ws = workspace_root();
    let bad_suite = tmp.path().join("bad_suite");
    let task_dir = bad_suite.join("task_01_sql_audit");
    copy_dir_all(&ws.join("fixtures/task_01_sql_audit"), &task_dir);
    fs::write(
        task_dir.join("solution.rs"),
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { println!(\"wrong\"); Ok(()) }\n",
    )
    .unwrap();

    let non_strict = run_tine(&[
        "bench",
        "--fixtures",
        bad_suite.to_str().unwrap(),
        "--skip-rustc",
    ]);
    assert!(non_strict.status.success());
    assert!(stderr_str(&non_strict).contains("bench warning"));

    let strict = run_tine(&[
        "bench",
        "--fixtures",
        bad_suite.to_str().unwrap(),
        "--skip-rustc",
        "--strict",
    ]);
    assert_eq!(strict.status.code(), Some(1));
}

#[test]
fn cli_serve_enforces_max_frame_bytes() {
    let mut child = Command::new(tine_bin())
        .args(["serve", "--max-frame-bytes", "64"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tine serve");

    let child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut writer = BufWriter::new(child_stdin);
    let mut reader = BufReader::new(child_stdout);
    let codec = FrameCodec::default();

    codec.client_handshake(&mut reader, &mut writer).unwrap();
    // Send a frame larger than 64 bytes -> server drops connection & exits non-zero
    codec
        .write_frame(
            &mut writer,
            &json!({"op": "check", "source": "a".repeat(256)}),
            &[],
        )
        .unwrap();

    let status = child.wait().unwrap();
    assert!(!status.success());
}

#[test]
fn cli_run_with_cow_overlay_store_manifest_and_work_commit() {
    let tmp = TestDir::new("cli_run_overlay");
    let repo_dir = tmp.path().join("repo");
    let store_dir = tmp.path().join("blob_store");
    let work_out = tmp.path().join("work_out");
    let manifest_path = tmp.path().join("overlay_manifest.json");
    let prog = tmp.path().join("prog.rs");

    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/app.rs"), "fn main() { println!(\"v1\"); }\n").unwrap();
    fs::write(repo_dir.join("stale.txt"), "remove me").unwrap();

    fs::write(
        &prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let before = cx.work.read_to_string("src/app.rs").await?;
    cx.work.write("src/app.rs", "fn main() { println!(\"v2\"); }\n").await?;
    cx.work.create_dir_all("notes").await?;
    cx.work.write("notes/summary.txt", &format!("was:{before}")).await?;
    cx.work.remove_file("stale.txt").await?;
    println!("overlay-ok");
    Ok(())
}
"#,
    )
    .unwrap();

    let out = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--repo",
        repo_dir.to_str().unwrap(),
        "--overlay",
        "--overlay-store",
        store_dir.to_str().unwrap(),
        "--overlay-manifest",
        manifest_path.to_str().unwrap(),
        "--work",
        work_out.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "tine run --overlay failed:\n{}",
        stderr_str(&out)
    );
    assert_eq!(stdout_str(&out), "overlay-ok\n");

    // Original repo directory MUST remain completely untouched!
    assert_eq!(
        fs::read_to_string(repo_dir.join("src/app.rs")).unwrap(),
        "fn main() { println!(\"v1\"); }\n"
    );
    assert!(repo_dir.join("stale.txt").is_file());
    assert!(!repo_dir.join("notes").exists());

    // Committed `--work` output contains the overlay mutations!
    assert_eq!(
        fs::read_to_string(work_out.join("src/app.rs")).unwrap(),
        "fn main() { println!(\"v2\"); }\n"
    );
    assert_eq!(
        fs::read_to_string(work_out.join("notes/summary.txt")).unwrap(),
        "was:fn main() { println!(\"v1\"); }\n"
    );

    // Manifest & diff JSON written cleanly, and blobs exist in `--overlay-store`.
    let manifest_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest_json["manifest"]["version"], 1);
    assert!(
        manifest_json["manifest"]["base_tree_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );
    assert_eq!(
        manifest_json["diff"].as_array().unwrap().len(),
        4
    );
    assert!(store_dir.is_dir());
}

#[test]
fn cli_serve_blob_store_work_overlay_and_overlay_commit() {
    let tmp = TestDir::new("cli_serve_overlay");
    let repo_dir = tmp.path().join("repo");
    let store_dir = tmp.path().join("blobs");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(repo_dir.join("seed.txt"), "seed-v1").unwrap();
    fs::write(target_dir.join("seed.txt"), "seed-v1").unwrap();

    let source = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let cur = cx.work.read_to_string("seed.txt").await?;
    cx.work.write("seed.txt", &format!("{cur}+edited")).await?;
    cx.work.write("added.txt", "brand-new").await?;
    println!("serve-overlay-done");
    Ok(())
}
"#;

    let mut child = Command::new(tine_bin())
        .args(["serve", "--blob-store", store_dir.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tine serve");

    let child_stdin = child.stdin.take().unwrap();
    let child_stdout = child.stdout.take().unwrap();
    let mut writer = BufWriter::new(child_stdin);
    let mut reader = BufReader::new(child_stdout);
    let codec = FrameCodec::default();

    let welcome = codec.client_handshake(&mut reader, &mut writer).unwrap();
    assert_eq!(welcome["protocol"], PROTOCOL_NAME);
    assert_eq!(welcome["vsn"], PROTOCOL_VERSION);

    codec
        .write_frame(
            &mut writer,
            &json!({
                "op": "start",
                "session_id": "srv-ov-1",
                "source": source,
                "grant": {
                    "repo_dir": repo_dir,
                    "work_overlay": {}
                },
                "limits": {}
            }),
            &[],
        )
        .unwrap();
    let done = codec.read_frame(&mut reader).unwrap();
    assert_eq!(done.op(), Some("done"));
    assert_eq!(done.header["stdout"], "serve-overlay-done\n");
    let manifest = done.header["work_overlay"].clone();
    assert!(manifest["base_tree_hash"].as_str().unwrap().starts_with("blake3:"));

    codec
        .write_frame(
            &mut writer,
            &json!({
                "op": "overlay_commit",
                "manifest": manifest,
                "target_dir": target_dir,
            }),
            &[],
        )
        .unwrap();
    let committed = codec.read_frame(&mut reader).unwrap();
    assert_eq!(committed.op(), Some("overlay_committed"));
    assert_eq!(committed.header["files_written"], 2);

    drop(writer);
    let status = child.wait().unwrap();
    assert!(status.success());

    // Original repo untouched; target updated.
    assert_eq!(fs::read_to_string(repo_dir.join("seed.txt")).unwrap(), "seed-v1");
    assert!(!repo_dir.join("added.txt").exists());
    assert_eq!(
        fs::read_to_string(target_dir.join("seed.txt")).unwrap(),
        "seed-v1+edited"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join("added.txt")).unwrap(),
        "brand-new"
    );
}

