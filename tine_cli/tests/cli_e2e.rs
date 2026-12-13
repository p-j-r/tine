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
#[cfg(unix)]
use tine_host::{FrameLimits, WireEncoding};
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

#[test]
fn cli_check_valid_json_invalid_lint_only_no_entrypoint_and_lib_dir() {
    let ws = workspace_root();
    let sol = ws.join("fixtures/task_01_sql_audit/solution.rs");
    let sol_str = sol.to_str().unwrap();

    // 1. Valid local-repo fixture solution under `--profile local` -> exit 0
    let ok_out = run_tine(&["check", sol_str, "--profile", "local"]);
    assert!(
        ok_out.status.success(),
        "expected exit 0, stderr: {}",
        stderr_str(&ok_out)
    );
    assert!(stdout_str(&ok_out).contains("blake3:"));

    // 2. Valid local-repo fixture solution with --json -> { ok: true, diagnostics: [], bytecode_hash: "blake3:..." }
    let json_out = run_tine(&["check", sol_str, "--profile", "local", "--json"]);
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

    let tmp = TestDir::new("check");

    // 2b. Default `tine check` (Wot profile) accepts `cx.vc` without `--profile`
    let vc_file = tmp.path().join("wot_vc.rs");
    fs::write(
        &vc_file,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let _bytes = tree.read("src/main.rs").await?;
    Ok(())
}
"#,
    )
    .unwrap();
    let vc_out = run_tine(&["check", vc_file.to_str().unwrap()]);
    assert!(
        vc_out.status.success(),
        "expected Wot default to accept cx.vc, stderr: {}",
        stderr_str(&vc_out)
    );
    assert!(stdout_str(&vc_out).contains("blake3:"));

    // 3. Invalid `unsafe` program -> exit 1 with T0001 on stderr and in --json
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
    assert!(
        run_tine(&["check", type_err_str, "--lint-only"])
            .status
            .success()
    );
    assert_eq!(
        run_tine(&["check", unsafe_str, "--lint-only"])
            .status
            .code(),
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
fn cli_check_capability_profiles_and_wot_default() {
    let tmp = TestDir::new("profiles");

    let vc_rw_file = tmp.path().join("vc_rw.rs");
    fs::write(
        &vc_rw_file,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let bytes = tree.read("src/main.rs").await?;
    let req = CommitReq {
        base_rev: String::from("r0"),
        change_id: String::from("c1"),
        expected_change_rev: String::from("r0"),
        edits: vec![VcEdit {
            path: String::from("src/main.rs"),
            content: Some(bytes),
        }],
        description: String::from("d"),
    };
    let rev = tree.commit(req).await?;
    let _sub = tree.submit(&rev.change_id, &rev.rev_id, false).await?;
    Ok(())
}
"#,
    )
    .unwrap();
    let vc_rw_str = vc_rw_file.to_str().unwrap();

    let vc_ro_file = tmp.path().join("vc_ro.rs");
    fs::write(
        &vc_ro_file,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let _bytes = tree.read("src/main.rs").await?;
    Ok(())
}
"#,
    )
    .unwrap();
    let vc_ro_str = vc_ro_file.to_str().unwrap();

    let repo_file = tmp.path().join("repo_only.rs");
    fs::write(
        &repo_file,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _s = cx.repo.read_to_string("README.md").await?;
    Ok(())
}
"#,
    )
    .unwrap();
    let repo_str = repo_file.to_str().unwrap();

    let std_fs_file = tmp.path().join("std_fs.rs");
    fs::write(
        &std_fs_file,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let _ = std::fs::read_to_string("x");
    Ok(())
}
"#,
    )
    .unwrap();
    let std_fs_str = std_fs_file.to_str().unwrap();

    // 1. Default `tine check` (Wot) accepts `cx.vc` read+commit+submit and rejects `cx.repo` (`T0110`)
    let vc_default_ok = run_tine(&["check", vc_rw_str]);
    assert!(
        vc_default_ok.status.success(),
        "default Wot should accept cx.vc read+commit+submit: {}",
        stderr_str(&vc_default_ok)
    );

    let repo_default_err = run_tine(&["check", repo_str, "--json"]);
    assert_eq!(repo_default_err.status.code(), Some(1));
    let repo_default_json: JsonValue =
        serde_json::from_str(&stdout_str(&repo_default_err)).unwrap();
    let repo_diags = repo_default_json["diagnostics"].as_array().unwrap();
    assert!(repo_diags.iter().any(|d| d["code"] == "T0110"));

    // Default `tine check` shows Wot (`cx.vc`) in `std::fs` T0005 help text
    let fs_wot = run_tine(&["check", std_fs_str, "--lint-only", "--json"]);
    assert_eq!(fs_wot.status.code(), Some(1));
    let fs_wot_json: JsonValue = serde_json::from_str(&stdout_str(&fs_wot)).unwrap();
    let fs_wot_help = fs_wot_json["diagnostics"][0]["help"].as_str().unwrap();
    assert!(
        fs_wot_help.contains("cx.vc"),
        "expected Wot help mentioning cx.vc, got: {fs_wot_help}"
    );

    // 2. `--profile wot-ro` accepts read-only `cx.vc` and rejects `commit` & `submit` (`T0110`)
    let wot_ro_read = run_tine(&["check", vc_ro_str, "--profile", "wot-ro"]);
    assert!(
        wot_ro_read.status.success(),
        "wot-ro should allow vc.read: {}",
        stderr_str(&wot_ro_read)
    );

    let wot_ro_write = run_tine(&["check", vc_rw_str, "--profile", "wot-ro", "--json"]);
    assert_eq!(wot_ro_write.status.code(), Some(1));
    let wot_ro_json: JsonValue = serde_json::from_str(&stdout_str(&wot_ro_write)).unwrap();
    let wot_ro_diags = wot_ro_json["diagnostics"].as_array().unwrap();
    assert!(wot_ro_diags.len() >= 2);
    assert!(wot_ro_diags.iter().all(|d| d["code"] == "T0110"));

    // 3. `--profile local` and `--repo .` accept `cx.repo` and show `cx.repo` in T0005 help text
    let local_ok = run_tine(&["check", repo_str, "--profile", "local"]);
    assert!(
        local_ok.status.success(),
        "--profile local should accept cx.repo: {}",
        stderr_str(&local_ok)
    );
    let repo_flag_ok = run_tine(&["check", repo_str, "--repo", "."]);
    assert!(
        repo_flag_ok.status.success(),
        "--repo . should accept cx.repo: {}",
        stderr_str(&repo_flag_ok)
    );

    for extra_args in [&["--profile", "local"][..], &["--repo", "."][..]] {
        let mut args = vec!["check", std_fs_str, "--lint-only", "--json"];
        args.extend_from_slice(extra_args);
        let fs_local = run_tine(&args);
        assert_eq!(fs_local.status.code(), Some(1));
        let fs_local_json: JsonValue = serde_json::from_str(&stdout_str(&fs_local)).unwrap();
        let help = fs_local_json["diagnostics"][0]["help"].as_str().unwrap();
        assert!(
            help.contains("cx.repo"),
            "expected local help mentioning cx.repo, got: {help}"
        );
    }
}

#[cfg(feature = "sim")]
#[test]
fn cli_run_and_replay_with_record_and_work() {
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

    // 2. `tine replay` reproduces identical stdout (auto-enabling REPO for repo logs)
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
}

#[test]
fn cli_run_lib_dir_replay_and_fuel_limit() {
    let tmp = TestDir::new("run_lib_fuel");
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
    let checked = check_source(src, CheckOptions::default());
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

    // Verify migrated V3 bytes restore into VM and run to completion
    let v2_bytes = fs::read(&v2_path).unwrap();
    let mut restored_vm = restore_vm(&v2_bytes, module).unwrap();
    let final_outcome = restored_vm.resume(Ok(TineJsonValue::Int(9876)));
    assert!(matches!(final_outcome, VmOutcome::Finished(_)));
    assert_eq!(restored_vm.stdout, "clock=9876\n");

    // 4. `snap sign` & `snap verify`
    let key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let sign_out = run_tine(&[
        "snap",
        "sign",
        v2_path.to_str().unwrap(),
        "--key-hex",
        key_hex,
    ]);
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

    // 2. `check` -> assert `checked` (passing `"profile": "local"` since solution.rs uses `cx.repo`)
    codec
        .write_frame(
            &mut writer,
            &json!({"op": "check", "id": "chk-e2e", "source": source, "profile": "local"}),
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
                            let prompt =
                                &spawn_prompts.iter().find(|(aid, _)| aid == id).unwrap().1;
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

#[cfg(unix)]
#[test]
fn cli_serve_nouse_stdio_fds_3_and_4() {
    let tmp = TestDir::new("nouse_stdio");
    let wot_source = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    Ok(())
}
"#;
    let pure_source = r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("nouse-stdio-ok");
    Ok(())
}
"#;

    let py_bridge = r#"
import fcntl, os, struct, subprocess, sys

tine_bin, out_path = sys.argv[1:3]
frame_hexes = sys.argv[3:]
frames_in = [bytes.fromhex(h) for h in frame_hexes]

r_in, w_in = os.pipe()
r_out, w_out = os.pipe()

def preexec():
    tmp_in = fcntl.fcntl(r_in, fcntl.F_DUPFD, 10)
    tmp_out = fcntl.fcntl(w_out, fcntl.F_DUPFD, 10)
    os.dup2(tmp_in, 3)
    os.dup2(tmp_out, 4)
    os.close(tmp_in)
    os.close(tmp_out)
    os.set_inheritable(3, True)
    os.set_inheritable(4, True)
    for fd in (r_in, w_in, r_out, w_out):
        if fd not in (3, 4):
            try:
                os.close(fd)
            except OSError:
                pass

def read_exact(fd, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)

def write_all(fd, data):
    view = memoryview(data)
    off = 0
    while off < len(view):
        off += os.write(fd, view[off:])

proc = subprocess.Popen(
    [tine_bin, "serve", "--nouse-stdio"],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    pass_fds=(3, 4),
    preexec_fn=preexec,
)
os.close(r_in)
os.close(w_out)

frames_out = bytearray()
for req in frames_in:
    write_all(w_in, req)
    len_prefix = read_exact(r_out, 4)
    (body_len,) = struct.unpack(">I", len_prefix)
    body = read_exact(r_out, body_len)
    frames_out.extend(len_prefix)
    frames_out.extend(body)

# Closing fd 3 sends EOF; verify clean fd 4 EOF and process exit 0.
os.close(w_in)
trailing = os.read(r_out, 4096)
os.close(r_out)
if trailing:
    sys.stderr.write(f"unexpected trailing bytes on fd 4: {trailing!r}\n")
    sys.exit(3)

out_stdout = proc.stdout.read()
out_stderr = proc.stderr.read()
rc = proc.wait()
with open(out_path, "wb") as f:
    f.write(frames_out)

if rc != 0:
    sys.stderr.write(f"child exited {rc}: {out_stderr.decode('utf-8', 'replace')}\n")
    sys.exit(rc)
if out_stdout != b"":
    sys.stderr.write(f"expected empty process stdout, got {out_stdout!r}\n")
    sys.exit(2)
"#;
    let py_path = tmp.path().join("bridge.py");
    fs::write(&py_path, py_bridge).unwrap();

    fn to_hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    for encoding in [WireEncoding::Json, WireEncoding::Etf] {
        let label = encoding.as_str();
        let out_path = tmp.path().join(format!("out_{label}.bin"));

        let json_codec = FrameCodec::new(FrameLimits::default());
        let negotiated_codec = FrameCodec::with_encoding(FrameLimits::default(), encoding);

        let hello_wire = json_codec
            .encode_frame(
                &json!({"op": "hello", "vsn": PROTOCOL_VERSION, "encoding": label}),
                &[],
            )
            .unwrap();
        let check_wire = negotiated_codec
            .encode_frame(
                &json!({"op": "check", "id": format!("chk-{label}"), "source": wot_source}),
                &[],
            )
            .unwrap();
        let start_wire = negotiated_codec
            .encode_frame(
                &json!({
                    "op": "start",
                    "session_id": format!("sess-{label}"),
                    "source": pure_source,
                    "grant": {},
                    "limits": {}
                }),
                &[],
            )
            .unwrap();

        let py_out = Command::new("python3")
            .args([
                py_path.to_str().unwrap(),
                tine_bin(),
                out_path.to_str().unwrap(),
                &to_hex(&hello_wire),
                &to_hex(&check_wire),
                &to_hex(&start_wire),
            ])
            .output()
            .expect("invoke python3 nouse-stdio harness");
        assert!(
            py_out.status.success(),
            "nouse-stdio ({label}) failed:\nstdout: {}\nstderr: {}",
            stdout_str(&py_out),
            stderr_str(&py_out)
        );

        let out_bytes = fs::read(&out_path).unwrap();
        let mut cursor = std::io::Cursor::new(&out_bytes);

        let welcome = json_codec.read_frame(&mut cursor).unwrap();
        assert_eq!(welcome.op(), Some("welcome"));
        assert_eq!(welcome.header["vsn"], PROTOCOL_VERSION);
        assert_eq!(welcome.header["protocol"], PROTOCOL_NAME);
        assert_eq!(welcome.header["encoding"], label);

        let checked = negotiated_codec.read_frame(&mut cursor).unwrap();
        assert_eq!(checked.op(), Some("checked"));
        assert_eq!(checked.header["id"], format!("chk-{label}"));
        assert_eq!(checked.header["ok"], true);
        assert!(
            checked.header["bytecode_hash"]
                .as_str()
                .unwrap()
                .starts_with("blake3:")
        );

        let done = negotiated_codec.read_frame(&mut cursor).unwrap();
        assert_eq!(done.op(), Some("done"));
        assert_eq!(done.header["session_id"], format!("sess-{label}"));
        assert_eq!(done.header["stdout"], "nouse-stdio-ok\n");

        assert!(
            negotiated_codec
                .read_frame_opt(&mut cursor)
                .unwrap()
                .is_none(),
            "unexpected trailing frame in {label} output"
        );
    }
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
fn cli_run_repo_mem_limit_and_error_metrics() {
    let tmp = TestDir::new("run_edges");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("msg.txt"), "hello-repo").unwrap();

    // 1. Explicit `--repo` without `--fixture` auto-enables `CapProfile::REPO`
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
    assert!(
        repo_run.status.success(),
        "stderr: {}",
        stderr_str(&repo_run)
    );
    assert_eq!(stdout_str(&repo_run), "hello-repo\n");

    // 1b. Running `cx.repo` without `--repo`/`--fixture`/`--profile` rejects under default Wot profile
    let missing_repo = run_tine(&["run", prog.to_str().unwrap()]);
    assert_eq!(missing_repo.status.code(), Some(1));
    assert!(stderr_str(&missing_repo).contains("T0110"));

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
    assert!(
        mem_err.contains("memory limit exceeded"),
        "stderr: {mem_err}"
    );
    assert!(mem_err.contains("fuel="), "stderr: {mem_err}");
    assert!(mem_err.contains("peak_memory_bytes="), "stderr: {mem_err}");

    // 3. Deterministic `cx.clock.now()` + `cx.rand.u64()` work in local `tine run` (with & without `sim`)
    let local_prog = tmp.path().join("local_clock_rand.rs");
    fs::write(
        &local_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    let r = cx.rand.range(10, 20).await?;
    println!("t={t} r={r}");
    Ok(())
}
"#,
    )
    .unwrap();
    let local_run = run_tine(&["run", local_prog.to_str().unwrap()]);
    assert!(
        local_run.status.success(),
        "stderr: {}",
        stderr_str(&local_run)
    );
    assert!(stdout_str(&local_run).starts_with("t=1700000000000 r="));

    #[cfg(not(feature = "sim"))]
    {
        // `--fixture` is cleanly rejected when built without `sim`
        let fx_err = run_tine(&[
            "run",
            local_prog.to_str().unwrap(),
            "--fixture",
            tmp.path().to_str().unwrap(),
        ]);
        assert_eq!(fx_err.status.code(), Some(1));
        assert!(stderr_str(&fx_err).contains("sim"));

        // Non-local `cx.vc` returns a clear PermissionDenied error in local `tine run`
        let vc_prog = tmp.path().join("vc_local_denied.rs");
        fs::write(
            &vc_prog,
            r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.vc.repo("acme/app").await?;
    Ok(())
}
"#,
        )
        .unwrap();
        let vc_err = run_tine(&["run", vc_prog.to_str().unwrap()]);
        assert_eq!(vc_err.status.code(), Some(1));
        assert!(stderr_str(&vc_err).contains("PermissionDenied"));
    }
}

#[cfg(feature = "sim")]
#[test]
fn cli_run_fixture_allow_exec_vs_denied_exec() {
    let tmp = TestDir::new("run_exec_fx");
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
    let checked = check_source(&fs::read_to_string(&prog).unwrap(), CheckOptions::default());
    let module = compile_program(&checked.program).unwrap();
    let mut vm = Vm::new(module, false, VmLimits::default()).unwrap();
    assert!(matches!(vm.run(), VmOutcome::HostCall(_)));
    let snap_bytes = tine_snap::snapshot_vm(&vm).unwrap();
    let snap_path = tmp.path().join("s.snap");
    fs::write(&snap_path, &snap_bytes).unwrap();

    let key_hex = "deadbeefcafebabe";
    let sign_out = run_tine(&[
        "snap",
        "sign",
        snap_path.to_str().unwrap(),
        "--key-hex",
        key_hex,
    ]);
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
fn cli_serve_enforces_max_frame_bytes() {
    let mut child = Command::new(tine_bin())
        .args(["serve", "--max-frame-bytes", "128"])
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
    // Send a frame larger than 128 bytes -> server drops connection & exits non-zero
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
    let log_path = tmp.path().join("overlay_calls.jsonl");
    let prog = tmp.path().join("prog.rs");

    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(
        repo_dir.join("src/app.rs"),
        "fn main() { println!(\"v1\"); }\n",
    )
    .unwrap();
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
        "--record",
        log_path.to_str().unwrap(),
        "--work",
        work_out.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "tine run --overlay failed:\n{}",
        stderr_str(&out)
    );
    assert_eq!(stdout_str(&out), "overlay-ok\n");

    let replay_out = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
    ]);
    assert!(
        replay_out.status.success(),
        "replay of overlay log failed:\n{}",
        stderr_str(&replay_out)
    );
    assert_eq!(stdout_str(&replay_out), "overlay-ok\n");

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
    assert_eq!(manifest_json["diff"].as_array().unwrap().len(), 4);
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
    assert!(
        manifest["base_tree_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );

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
    assert_eq!(
        fs::read_to_string(repo_dir.join("seed.txt")).unwrap(),
        "seed-v1"
    );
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
