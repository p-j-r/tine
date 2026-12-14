#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value as JsonValue, json};
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_host::{FrameCodec, PROTOCOL_NAME};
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
    let d0 = diags.iter().find(|d| d["code"] == "T0001").unwrap();
    assert_eq!(d0["severity"], "error");
    assert!(d0["span"]["start"].is_u64());
    assert!(d0["span"]["end"].is_u64());
    assert_eq!(d0["span"]["start_line"], 2);
    assert!(d0["span"]["start_col"].as_u64().unwrap() >= 1);
    assert_eq!(d0["span"]["end_line"], 2);
    assert!(d0["span"]["end_col"].as_u64().unwrap() > d0["span"]["start_col"].as_u64().unwrap());
    assert!(d0["snippet"].as_str().unwrap().contains("unsafe"));
    assert_eq!(d0["suggestion"], d0["help"]);
    assert!(!d0["suggestion"].as_str().unwrap().is_empty());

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
    assert_eq!(fs_wot_json["diagnostics"][0]["suggestion"].as_str().unwrap(), fs_wot_help);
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
    assert_eq!(wot_ro_diags.len(), 1);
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
    assert!(stderr_str(&low_fuel).contains("fuel limit exceeded (max 10)"));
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
            &json!({"op": "hello", "vsn": WireEncoding::Json.protocol_version()}),
            &[],
        )
        .unwrap();
    let welcome = codec.read_frame(&mut reader).unwrap();
    assert_eq!(welcome.op(), Some("welcome"));
    assert_eq!(welcome.header["vsn"], WireEncoding::Json.protocol_version());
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

    for encoding in [WireEncoding::Json, WireEncoding::Cbor] {
        let label = encoding.as_str();
        let vsn = encoding.protocol_version();
        let out_path = tmp.path().join(format!("out_{label}.bin"));

        let json_codec = FrameCodec::new(FrameLimits::default());
        let negotiated_codec = FrameCodec::with_encoding(FrameLimits::default(), encoding);

        let hello_wire = json_codec
            .encode_frame(
                &json!({"op": "hello", "vsn": vsn, "encoding": label}),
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
            .expect("invoke python3 nouse-stdio client");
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
        assert_eq!(welcome.header["vsn"], vsn);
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

    // 2. Tight `--mem` limit causes exit 1; metrics are suppressed unless `--verbose` (`P5`, `P23`)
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
        mem_err.contains("memory limit exceeded (max 256 bytes)"),
        "stderr: {mem_err}"
    );
    assert!(!mem_err.contains("fuel="), "unexpected metrics without -v: {mem_err}");
    assert!(
        !mem_err.contains("peak_memory_bytes="),
        "unexpected metrics without -v: {mem_err}"
    );

    let mem_run_v = run_tine(&[
        "run",
        alloc_prog.to_str().unwrap(),
        "--mem",
        "256",
        "--verbose",
    ]);
    assert_eq!(mem_run_v.status.code(), Some(1));
    let mem_v_err = stderr_str(&mem_run_v);
    assert!(mem_v_err.contains("fuel="), "stderr: {mem_v_err}");
    assert!(
        mem_v_err.contains("peak_memory_bytes="),
        "stderr: {mem_v_err}"
    );
    assert!(mem_v_err.contains(" / 256"), "stderr: {mem_v_err}");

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
        // `--fixture` and `--vc` are cleanly rejected when built without `sim`
        let fx_err = run_tine(&[
            "run",
            local_prog.to_str().unwrap(),
            "--fixture",
            tmp.path().to_str().unwrap(),
        ]);
        assert_eq!(fx_err.status.code(), Some(1));
        assert!(stderr_str(&fx_err).contains("sim"));

        let vc_flag_err = run_tine(&[
            "run",
            local_prog.to_str().unwrap(),
            "--vc",
            &format!("demo={}", tmp.path().display()),
        ]);
        assert_eq!(vc_flag_err.status.code(), Some(1));
        assert!(stderr_str(&vc_flag_err).contains("sim"));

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
            "exec": [{"cmd_contains": "echo", "status": 0, "output": "ok-exec\n"}]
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
    let res = cx.exec.run("echo hi", None).await?;
    print!("{}", res.output);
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
    assert_eq!(welcome["vsn"], WireEncoding::Json.protocol_version());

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

#[cfg(feature = "sim")]
#[test]
fn cli_run_vc_plain_git_task_demo_and_not_found_hint() {
    let tmp = TestDir::new("vc_mounts");
    let plain_dir = tmp.path().join("plain_repo");
    fs::create_dir_all(plain_dir.join("src")).unwrap();
    fs::write(plain_dir.join("src/lib.rs"), "pub fn val() -> i64 { 7 }\n").unwrap();

    // 1. Plain directory `--vc demo=<dir>` with read + in-memory commit without mutating disk
    let plain_prog = tmp.path().join("vc_plain.rs");
    fs::write(
        &plain_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("demo").await?.at("main@tip").await?;
    let before = tree.read("src/lib.rs").await?;
    let rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "chg-1".to_string(),
        expected_change_rev: String::new(),
        edits: vec![VcEdit {
            path: "src/lib.rs".to_string(),
            content: Some(b"pub fn val() -> i64 { 42 }\n".to_vec()),
        }],
        description: "bump val".to_string(),
    }).await?;
    let after = cx.vc.repo("demo").await?.at(&rev.rev_id).await?.read("src/lib.rs").await?;
    let diff = tree.diff("main@tip", &rev.rev_id).await?;
    println!(
        "before_hash={} after_hash={} has_42={}",
        tine_std::hash::blake3(&before),
        tine_std::hash::blake3(&after),
        diff.contains("+pub fn val() -> i64 { 42 }"),
    );
    Ok(())
}
"#,
    )
    .unwrap();
    let plain_out = run_tine(&[
        "run",
        plain_prog.to_str().unwrap(),
        "--vc",
        &format!("demo={}", plain_dir.display()),
    ]);
    assert!(
        plain_out.status.success(),
        "stderr: {}",
        stderr_str(&plain_out)
    );
    assert!(stdout_str(&plain_out).contains("has_42=true"));
    assert_eq!(
        fs::read_to_string(plain_dir.join("src/lib.rs")).unwrap(),
        "pub fn val() -> i64 { 7 }\n"
    );

    // 2. Git repository `--vc upstream=git:<dir>` with real commits, diff, log, blame
    let git_dir = tmp.path().join("git_repo");
    fs::create_dir_all(git_dir.join("src")).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&git_dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    fs::write(git_dir.join("src/a.txt"), "v1\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "first commit"]);
    fs::write(git_dir.join("src/a.txt"), "v2\n").unwrap();
    fs::write(git_dir.join("src/b.txt"), "added\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "second commit"]);

    let git_prog = tmp.path().join("vc_git.rs");
    fs::write(
        &git_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("upstream").await?.at("main@tip").await?;
    let diff = tree.diff("main@1", "main@tip").await?;
    let log = tree.log(Some("src/a.txt"), 10).await?;
    let blame = tree.blame("src/a.txt").await?;
    println!(
        "has_null={} log_len={} blame_by={}",
        diff.contains("--- /dev/null"),
        log.len(),
        blame[0].by,
    );
    Ok(())
}
"#,
    )
    .unwrap();
    let git_out = run_tine(&[
        "run",
        git_prog.to_str().unwrap(),
        "--vc",
        &format!("upstream=git:{}", git_dir.display()),
    ]);
    assert!(git_out.status.success(), "stderr: {}", stderr_str(&git_out));
    assert_eq!(stdout_str(&git_out), "has_null=true log_len=2 blame_by=Tester\n");

    // 3. `fixtures/task_vc_demo` executes cleanly end-to-end
    let ws = workspace_root();
    let vc_demo_dir = ws.join("fixtures/task_vc_demo");
    let vc_demo_task = vc_demo_dir.join("task.rs");
    let vc_demo_out = run_tine(&[
        "run",
        vc_demo_task.to_str().unwrap(),
        "--fixture",
        vc_demo_dir.to_str().unwrap(),
    ]);
    assert!(
        vc_demo_out.status.success(),
        "task_vc_demo failed: {}",
        stderr_str(&vc_demo_out)
    );
    assert!(stdout_str(&vc_demo_out).contains("diff_added=true diff_deleted=true"));

    // 4. Missing repo without `--vc` / `--fixture` gives concise single error + actionable hint (`P2`, `P5`)
    let billing_prog = tmp.path().join("missing_vc.rs");
    fs::write(
        &billing_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.vc.repo("billing").await?;
    Ok(())
}
"#,
    )
    .unwrap();
    let not_found_out = run_tine(&["run", billing_prog.to_str().unwrap()]);
    assert_eq!(not_found_out.status.code(), Some(1));
    let err_txt = stderr_str(&not_found_out);
    assert!(
        err_txt.contains("error: repository not found: billing (NotFound)"),
        "stderr was:\n{err_txt}"
    );
    assert!(err_txt.contains("--vc <name>=<dir>"), "stderr: {err_txt}");
    assert!(err_txt.contains("--vc <name>=git:<dir>"), "stderr: {err_txt}");
    assert!(err_txt.contains("--fixture <dir>"), "stderr: {err_txt}");
    assert!(
        err_txt.contains("--profile local --repo <dir>"),
        "stderr: {err_txt}"
    );
    assert!(!err_txt.contains("fuel="), "unexpected metrics: {err_txt}");
}

#[test]
fn cli_run_output_hygiene_and_json_mode() {
    let tmp = TestDir::new("run_json");

    // 1. Success JSON output
    let ok_prog = tmp.path().join("ok.rs");
    fs::write(
        &ok_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("hello-out");
    eprintln!("hello-err");
    Ok(())
}
"#,
    )
    .unwrap();
    let ok_json = run_tine(&["run", ok_prog.to_str().unwrap(), "--json"]);
    assert!(ok_json.status.success(), "stderr: {}", stderr_str(&ok_json));
    assert_eq!(stderr_str(&ok_json), "");
    let parsed_ok: JsonValue = serde_json::from_str(&stdout_str(&ok_json)).unwrap();
    assert_eq!(parsed_ok["ok"], true);
    assert_eq!(parsed_ok["stdout"], "hello-out\n");
    assert_eq!(parsed_ok["stderr"], "hello-err\n");
    assert!(parsed_ok.get("error").is_none());
    assert!(parsed_ok.get("paused").is_none());
    assert!(parsed_ok["fuel_used"].as_u64().unwrap() > 0);
    assert_eq!(parsed_ok["fuel_limit"], 100_000_000);
    assert!(parsed_ok["peak_memory_bytes"].is_u64());
    assert!(
        parsed_ok["bytecode_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );

    // 2. Guest Err(TineError) JSON output
    let err_prog = tmp.path().join("guest_err.rs");
    fs::write(
        &err_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    Err(TineError::NotFound("repository not found: billing".to_string()))
}
"#,
    )
    .unwrap();
    let err_json = run_tine(&["run", err_prog.to_str().unwrap(), "--json"]);
    assert_eq!(err_json.status.code(), Some(1));
    assert_eq!(stderr_str(&err_json), "");
    let parsed_err: JsonValue = serde_json::from_str(&stdout_str(&err_json)).unwrap();
    assert_eq!(parsed_err["ok"], false);
    assert_eq!(parsed_err["error"]["kind"], "NotFound");
    assert_eq!(
        parsed_err["error"]["message"],
        "repository not found: billing"
    );
    assert!(parsed_err["fuel_used"].is_u64());
    assert_eq!(parsed_err["fuel_limit"], 100_000_000);
    assert!(
        parsed_err["bytecode_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );

    // 3. LimitExceeded JSON output
    let loop_prog = tmp.path().join("loop.rs");
    fs::write(
        &loop_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut i = 0i64;
    while i < 1000 { i += 1; }
    Ok(())
}
"#,
    )
    .unwrap();
    let lim_json = run_tine(&["run", loop_prog.to_str().unwrap(), "--fuel", "15", "--json"]);
    assert_eq!(lim_json.status.code(), Some(1));
    assert_eq!(stderr_str(&lim_json), "");
    let parsed_lim: JsonValue = serde_json::from_str(&stdout_str(&lim_json)).unwrap();
    assert_eq!(parsed_lim["ok"], false);
    assert_eq!(parsed_lim["error"]["kind"], "fuel_exhausted");
    assert_eq!(parsed_lim["error"]["limit_kind"], "fuel_exhausted");
    assert_eq!(parsed_lim["fuel_limit"], 15);
    assert!(parsed_lim["fuel_used"].is_u64());
    assert!(
        parsed_lim["bytecode_hash"]
            .as_str()
            .unwrap()
            .starts_with("blake3:")
    );
    assert!(
        parsed_lim["error"]["message"]
            .as_str()
            .unwrap()
            .contains("(max 15)")
    );

    // 4. Check failure on `tine run` omits redundant `tine_check failed` and returns pure JSON under `--json`
    let bad_prog = tmp.path().join("bad_check.rs");
    fs::write(
        &bad_prog,
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { unsafe { let _x = 1; } Ok(()) }\n",
    )
    .unwrap();
    let bad_human = run_tine(&["run", bad_prog.to_str().unwrap()]);
    assert_eq!(bad_human.status.code(), Some(1));
    let bad_human_err = stderr_str(&bad_human);
    assert!(bad_human_err.contains("T0001"), "stderr: {bad_human_err}");
    assert!(
        !bad_human_err.contains("tine_check failed"),
        "unexpected redundant error line: {bad_human_err}"
    );

    let bad_json = run_tine(&["run", bad_prog.to_str().unwrap(), "--json"]);
    assert_eq!(bad_json.status.code(), Some(1));
    assert_eq!(stderr_str(&bad_json), "");
    let parsed_bad: JsonValue = serde_json::from_str(&stdout_str(&bad_json)).unwrap();
    assert_eq!(parsed_bad["ok"], false);
    assert_eq!(parsed_bad["error"]["kind"], "check");
    assert_eq!(parsed_bad["fuel_used"], 0);
    assert_eq!(parsed_bad["fuel_limit"], 100_000_000);
    assert_eq!(parsed_bad["peak_memory_bytes"], 0);
    assert_eq!(parsed_bad["bytecode_hash"], "");

    // 5. Panic on `tine run` and `tine run --json`
    let panic_prog = tmp.path().join("panic_prog.rs");
    fs::write(
        &panic_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    panic!("kaboom");
}
"#,
    )
    .unwrap();
    let panic_human = run_tine(&["run", panic_prog.to_str().unwrap()]);
    assert_eq!(panic_human.status.code(), Some(1));
    assert!(stderr_str(&panic_human).contains("guest panicked: kaboom"));

    let panic_json = run_tine(&["run", panic_prog.to_str().unwrap(), "--json"]);
    assert_eq!(panic_json.status.code(), Some(1));
    assert_eq!(stderr_str(&panic_json), "");
    let parsed_panic: JsonValue = serde_json::from_str(&stdout_str(&panic_json)).unwrap();
    assert_eq!(parsed_panic["ok"], false);
    assert_eq!(parsed_panic["error"]["kind"], "panic");
    assert!(
        parsed_panic["error"]["message"]
            .as_str()
            .unwrap()
            .contains("kaboom")
    );
}

#[test]
fn cli_help_profiles_matrix_and_compiled_feature_truth() {
    for sub in [
        &[][..],
        &["check"][..],
        &["run"][..],
        &["resume"][..],
        &["replay"][..],
        &["serve"][..],
    ] {
        let mut args = sub.to_vec();
        args.push("--help");
        let out = run_tine(&args);
        assert!(out.status.success(), "help {:?} failed", sub);
        let help = stdout_str(&out);
        for jargon in [
            "HostCallLog",
            "FsBlobStore",
            "CapProfile::REPO",
            "WasmFastPathRunner",
            "§2.2",
            "Appendix A.4",
        ] {
            assert!(
                !help.contains(jargon),
                "unexpected internal jargon `{jargon}` in `{:?}` help:\n{help}",
                sub
            );
        }
    }

    for sub in ["check", "run", "replay"] {
        let out = run_tine(&[sub, "--help"]);
        let help = stdout_str(&out);
        for tok in ["wot-ro", "local", "pure", "vc-write", "transcript"] {
            assert!(
                help.contains(tok),
                "missing profile matrix token `{tok}` in `tine {sub} --help`"
            );
        }
    }

    let run_help = stdout_str(&run_tine(&["run", "--help"]));
    for limit_default in ["100000000", "67108864", "512", "4194304", "10000"] {
        assert!(
            run_help.contains(limit_default),
            "missing default limit `{limit_default}` in `tine run --help`"
        );
    }

    #[cfg(feature = "sim")]
    assert!(run_help.contains("sim=enabled"));
    #[cfg(not(feature = "sim"))]
    {
        assert!(run_help.contains("sim=disabled"));
        assert!(run_help.contains("tine resume"));
        assert!(!run_help.contains("--vc <NAME=SPEC>"));
    }
    for key in ["paused", "snapshot_path", "paused_at", "error.limit_kind", "error.hint"] {
        assert!(
            run_help.contains(key),
            "missing `{key}` in `tine run --help`:\n{run_help}"
        );
    }
    let resume_help = stdout_str(&run_tine(&["resume", "--help"]));
    for key in ["paused", "snapshot_path", "paused_at", "error.limit_kind", "error.hint"] {
        assert!(
            resume_help.contains(key),
            "missing `{key}` in `tine resume --help`:\n{resume_help}"
        );
    }
    let serve_help = stdout_str(&run_tine(&["serve", "--help"]));
    assert!(
        serve_help.contains("4194304") || serve_help.contains("4 MiB"),
        "expected default frame limit in `tine serve --help`:\n{serve_help}"
    );
    let replay_help = stdout_str(&run_tine(&["replay", "--help"]));
    assert!(replay_help.contains("--fuel-limit"), "replay help:\n{replay_help}");
    assert!(replay_help.contains("--mem-bytes"), "replay help:\n{replay_help}");
    assert!(replay_help.contains("--json"), "replay help:\n{replay_help}");
    assert!(!run_help.contains("wasm-fastpath"));
    assert!(!run_help.contains("--fast-path"));

    // Invalid profile error lists presets and capability tokens
    let tmp = TestDir::new("bad_profile");
    let prog = tmp.path().join("p.rs");
    fs::write(
        &prog,
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }\n",
    )
    .unwrap();
    let bad_prof = run_tine(&["check", prog.to_str().unwrap(), "--profile", "does-not-exist"]);
    assert_eq!(bad_prof.status.code(), Some(1));
    let prof_err = stderr_str(&bad_prof);
    assert!(prof_err.contains("wot-ro"), "stderr: {prof_err}");
    assert!(prof_err.contains("vc-write"), "stderr: {prof_err}");
}

#[test]
fn cli_run_limits_depth_output_host_calls_and_verbose_breakdown() {
    let tmp = TestDir::new("limits");

    // 1. `--max-depth`
    let rec_prog = tmp.path().join("recurse.rs");
    fs::write(
        &rec_prog,
        r#"
use tine_std::prelude::*;
fn dive(n: i64) -> i64 {
    if n <= 0 { 0 } else { 1 + dive(n - 1) }
}
pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", dive(20));
    Ok(())
}
"#,
    )
    .unwrap();
    let depth_out = run_tine(&["run", rec_prog.to_str().unwrap(), "--max-depth", "5"]);
    assert_eq!(depth_out.status.code(), Some(1));
    assert!(
        stderr_str(&depth_out).contains("recursion depth limit exceeded (max 5)"),
        "stderr: {}",
        stderr_str(&depth_out)
    );

    // 2. `--max-output`
    let out_prog = tmp.path().join("noisy.rs");
    fs::write(
        &out_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    println!("0123456789abcdef0123456789abcdef");
    Ok(())
}
"#,
    )
    .unwrap();
    let output_lim = run_tine(&["run", out_prog.to_str().unwrap(), "--max-output", "8"]);
    assert_eq!(output_lim.status.code(), Some(1));
    assert!(
        stderr_str(&output_lim).contains("output limit exceeded (max 8 bytes)"),
        "stderr: {}",
        stderr_str(&output_lim)
    );

    // 3. `--max-host-calls` + `-v` breakdown
    let hc_prog = tmp.path().join("host_calls.rs");
    fs::write(
        &hc_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.clock.now().await?;
    let _ = cx.clock.now().await?;
    let _ = cx.clock.now().await?;
    Ok(())
}
"#,
    )
    .unwrap();
    let hc_fail = run_tine(&["run", hc_prog.to_str().unwrap(), "--max-host-calls", "2"]);
    assert_eq!(hc_fail.status.code(), Some(1));
    assert!(
        stderr_str(&hc_fail).contains("(max 2)"),
        "stderr: {}",
        stderr_str(&hc_fail)
    );

    let hc_ok_v = run_tine(&[
        "run",
        hc_prog.to_str().unwrap(),
        "--max-host-calls",
        "5",
        "--verbose",
    ]);
    assert!(hc_ok_v.status.success(), "stderr: {}", stderr_str(&hc_ok_v));
    let v_err = stderr_str(&hc_ok_v);
    assert!(v_err.contains("host_calls: 3 / 5"), "stderr: {v_err}");
    assert!(v_err.contains("max_depth: 512"), "stderr: {v_err}");
}

#[test]
fn cli_snap_key_file_and_env_var_hygiene() {
    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.clock.now().await?;
    Ok(())
}
"#;
    let checked = check_source(src, CheckOptions::default());
    let module = compile_program(&checked.program).unwrap();
    let mut vm = Vm::new(module, false, VmLimits::default()).unwrap();
    assert!(matches!(vm.run(), VmOutcome::HostCall(_)));
    let snap_bytes = tine_snap::snapshot_vm(&vm).unwrap();

    let tmp = TestDir::new("snap_key");
    let snap_path = tmp.path().join("s.snap");
    fs::write(&snap_path, &snap_bytes).unwrap();

    let key_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    let key_file = tmp.path().join("secret.key");
    fs::write(&key_file, format!("  {key_hex}\n")).unwrap();

    // 1. `--key-file` sign and verify
    let sign_file = run_tine(&[
        "snap",
        "sign",
        snap_path.to_str().unwrap(),
        "--key-file",
        key_file.to_str().unwrap(),
    ]);
    assert!(sign_file.status.success(), "stderr: {}", stderr_str(&sign_file));
    let tag = stdout_str(&sign_file).trim().to_string();

    let verify_file = run_tine(&[
        "snap",
        "verify",
        snap_path.to_str().unwrap(),
        "--key-file",
        key_file.to_str().unwrap(),
        "--tag",
        &tag,
    ]);
    assert!(
        verify_file.status.success(),
        "stderr: {}",
        stderr_str(&verify_file)
    );

    // 2. `TINE_SNAP_KEY_HEX` fallback
    let sign_env = Command::new(tine_bin())
        .args(["snap", "sign", snap_path.to_str().unwrap()])
        .env("TINE_SNAP_KEY_HEX", key_hex)
        .output()
        .unwrap();
    assert!(sign_env.status.success(), "stderr: {}", stderr_str(&sign_env));
    assert_eq!(stdout_str(&sign_env).trim(), tag);

    let verify_env = Command::new(tine_bin())
        .args(["snap", "verify", snap_path.to_str().unwrap(), "--tag", &tag])
        .env("TINE_SNAP_KEY_HEX", key_hex)
        .output()
        .unwrap();
    assert!(verify_env.status.success());

    // 3. Mutual exclusion between `--key-hex` and `--key-file`
    let conflict = run_tine(&[
        "snap",
        "sign",
        snap_path.to_str().unwrap(),
        "--key-hex",
        key_hex,
        "--key-file",
        key_file.to_str().unwrap(),
    ]);
    assert_eq!(conflict.status.code(), Some(2));

    // 4. Invalid key file rejects cleanly
    let bad_key_file = tmp.path().join("bad.key");
    fs::write(&bad_key_file, "not-valid-hex\n").unwrap();
    let bad_key = run_tine(&[
        "snap",
        "sign",
        snap_path.to_str().unwrap(),
        "--key-file",
        bad_key_file.to_str().unwrap(),
    ]);
    assert_eq!(bad_key.status.code(), Some(1));
    assert!(stderr_str(&bad_key).contains("invalid"));
}

#[test]
fn cli_determinism_seeds_clock_modes_and_replay_provenance() {
    let tmp = TestDir::new("det_prov");
    let prog = tmp.path().join("clock_rand.rs");
    fs::write(
        &prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let t = cx.clock.now().await?;
    let r = cx.rand.u64().await?;
    println!("t={t} r={r}");
    Ok(())
}
"#,
    )
    .unwrap();

    // 1. `--clock-ms` and `--rand-seed` produce reproducible custom output
    let r1 = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--clock-ms",
        "9000",
        "--rand-seed",
        "12345",
    ]);
    let r2 = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--clock-ms",
        "9000",
        "--rand-seed",
        "12345",
    ]);
    assert!(r1.status.success(), "stderr: {}", stderr_str(&r1));
    assert!(stdout_str(&r1).starts_with("t=9000 r="));
    assert_eq!(stdout_str(&r1), stdout_str(&r2));

    // 2. `--clock real` requires `--record` and conflicts with `--clock-ms`
    let missing_rec = run_tine(&["run", prog.to_str().unwrap(), "--clock", "real"]);
    assert_eq!(missing_rec.status.code(), Some(2));

    let log_path = tmp.path().join("calls.jsonl");
    let conflict_ms = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--clock",
        "real",
        "--clock-ms",
        "100",
        "--record",
        log_path.to_str().unwrap(),
    ]);
    assert_eq!(conflict_ms.status.code(), Some(1));
    assert!(stderr_str(&conflict_ms).contains("conflicts"));

    #[cfg(feature = "sim")]
    {
        let real_run = run_tine(&[
            "run",
            prog.to_str().unwrap(),
            "--clock",
            "real",
            "--record",
            log_path.to_str().unwrap(),
        ]);
        assert!(real_run.status.success(), "stderr: {}", stderr_str(&real_run));
        let real_stdout = stdout_str(&real_run);
        assert!(real_stdout.starts_with("t=1"), "stdout: {real_stdout}");

        // Replay reproduces exact wall-clock output
        let real_replay = run_tine(&[
            "replay",
            prog.to_str().unwrap(),
            "--log",
            log_path.to_str().unwrap(),
            "--strict",
        ]);
        assert!(
            real_replay.status.success(),
            "stderr: {}",
            stderr_str(&real_replay)
        );
        assert_eq!(stdout_str(&real_replay), real_stdout);
    }

    // 3. Replay provenance header written on `--record`, defaulted on `replay`, checked on `--strict`
    let pure_log = tmp.path().join("pure.jsonl");
    let pure_run = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--profile",
        "pure",
        "--record",
        pure_log.to_str().unwrap(),
    ]);
    assert!(pure_run.status.success(), "stderr: {}", stderr_str(&pure_run));
    let log_txt = fs::read_to_string(&pure_log).unwrap();
    let first_line: JsonValue = serde_json::from_str(log_txt.lines().next().unwrap()).unwrap();
    assert_eq!(first_line["kind"], "tine_replay_header");
    assert_eq!(first_line["version"], 1);
    assert_eq!(first_line["profile"], "pure");
    assert_eq!(first_line["allow_exec"], false);
    assert!(first_line.get("capability").is_none());

    // Strict succeeds when matching (profile defaulted from header)
    let strict_ok = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
        "--strict",
    ]);
    assert!(strict_ok.status.success(), "stderr: {}", stderr_str(&strict_ok));

    // Profile mismatch warns without `--strict`, fails with `--strict`
    let warn_prof = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
        "--profile",
        "local",
    ]);
    assert!(warn_prof.status.success());
    assert!(stderr_str(&warn_prof).contains("warning:"));

    let strict_prof_fail = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
        "--profile",
        "local",
        "--strict",
    ]);
    assert_eq!(strict_prof_fail.status.code(), Some(1));

    // `--allow-exec` mismatch warns without `--strict`, fails with `--strict`
    let warn_exec = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
        "--allow-exec",
    ]);
    assert!(warn_exec.status.success());
    assert!(stderr_str(&warn_exec).contains("warning:"));

    let strict_exec_fail = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
        "--allow-exec",
        "--strict",
    ]);
    assert_eq!(strict_exec_fail.status.code(), Some(1));

    // Modified source warns without `--strict` and fails with `--strict`
    let edited_prog = tmp.path().join("edited_clock_rand.rs");
    fs::write(
        &edited_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    // comment changes source_hash while calls stay identical
    let t = cx.clock.now().await?;
    let r = cx.rand.u64().await?;
    println!("t={t} r={r}");
    Ok(())
}
"#,
    )
    .unwrap();
    let warn_src = run_tine(&[
        "replay",
        edited_prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
    ]);
    assert!(warn_src.status.success());
    assert!(stderr_str(&warn_src).contains("warning:"));

    let strict_src_fail = run_tine(&[
        "replay",
        edited_prog.to_str().unwrap(),
        "--log",
        pure_log.to_str().unwrap(),
        "--strict",
    ]);
    assert_eq!(strict_src_fail.status.code(), Some(1));

    // Legacy headerless log succeeds normally, fails under `--strict`
    let legacy_log = tmp.path().join("legacy.jsonl");
    let body_lines: Vec<&str> = log_txt.lines().skip(1).collect();
    fs::write(&legacy_log, format!("{}\n", body_lines.join("\n"))).unwrap();
    let legacy_ok = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        legacy_log.to_str().unwrap(),
    ]);
    assert!(legacy_ok.status.success(), "stderr: {}", stderr_str(&legacy_ok));
    let legacy_strict_fail = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        legacy_log.to_str().unwrap(),
        "--strict",
    ]);
    assert_eq!(legacy_strict_fail.status.code(), Some(1));

    // `tine replay` rejects determinism flags
    for bad_flag in [
        &["--rand-seed", "1"][..],
        &["--clock-ms", "1"][..],
        &["--clock", "virtual"][..],
    ] {
        let mut cmd_args = vec!["replay", prog.to_str().unwrap(), "--log", pure_log.to_str().unwrap()];
        cmd_args.extend_from_slice(bad_flag);
        let rejected = run_tine(&cmd_args);
        assert_eq!(rejected.status.code(), Some(2));
    }
}

#[test]
fn cli_check_json_diagnostics_schema_and_actionable_suggestions() {
    let tmp = TestDir::new("check_json_schema");
    let prog = tmp.path().join("bad_deps.rs");
    fs::write(
        &prog,
        r#"use serde::Deserialize;
use anyhow::Result;
use std::collections::HashMap;
use std::fs;
use tine_std::prelude::*;

pub async fn run(_cx: Cx) -> Result<()> {
    let _m: HashMap<String, i64> = HashMap::new();
    let _ = fs::read_to_string("a.txt");
    Ok(())
}
"#,
    )
    .unwrap();

    let out = run_tine(&["check", prog.to_str().unwrap(), "--json", "--profile", "local"]);
    assert_eq!(out.status.code(), Some(1));
    let parsed: JsonValue = serde_json::from_str(&stdout_str(&out)).unwrap();
    assert_eq!(parsed["ok"], false);
    assert!(parsed["bytecode_hash"].is_null());
    let diags = parsed["diagnostics"].as_array().unwrap();
    assert!(diags.len() >= 4, "expected at least 4 diagnostics, got: {parsed}");

    for d in diags {
        assert_eq!(d["severity"], "error");
        assert!(d["code"].as_str().unwrap().starts_with('T'));
        assert!(!d["message"].as_str().unwrap().is_empty());
        assert!(d["span"]["start"].is_u64());
        assert!(d["span"]["end"].is_u64());
        assert!(d["span"]["start_line"].as_u64().unwrap() >= 1);
        assert!(d["span"]["start_col"].as_u64().unwrap() >= 1);
        assert!(d["span"]["end_line"].as_u64().unwrap() >= d["span"]["start_line"].as_u64().unwrap());
        assert!(d["span"]["end_col"].as_u64().unwrap() >= 1);
        assert!(!d["snippet"].as_str().unwrap().is_empty());
    }

    let has_sugg = |needle: &str| {
        diags.iter().any(|d| {
            d["suggestion"]
                .as_str()
                .unwrap_or("")
                .contains(needle)
        })
    };
    assert!(has_sugg("tine_std::json::{to_json, from_json"));
    assert!(has_sugg("tine_std::Result<T>"));
    assert!(has_sugg("tine_std::collections::HashMap"));
    assert!(has_sugg("cx.repo.read_to_string"));
}

#[test]
fn cli_run_canonical_flags_seed_fuel_limit_mem_bytes_and_timeout_ms() {
    let tmp = TestDir::new("canon_flags");

    // 1. `--seed` produces identical random numbers and `--fuel-limit` / `--mem-bytes` enforce limits
    let rand_prog = tmp.path().join("rand.rs");
    fs::write(
        &rand_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let a = cx.rand.u64().await?;
    let b = cx.rand.u64().await?;
    println!("{a}:{b}");
    Ok(())
}
"#,
    )
    .unwrap();
    let r1 = run_tine(&[
        "run",
        rand_prog.to_str().unwrap(),
        "--seed",
        "424242",
        "--fuel-limit",
        "100000",
        "--mem-bytes",
        "1048576",
        "--json",
    ]);
    let r2 = run_tine(&[
        "run",
        rand_prog.to_str().unwrap(),
        "--rand-seed",
        "424242",
        "--fuel",
        "100000",
        "--mem",
        "1048576",
        "--json",
    ]);
    assert!(r1.status.success(), "stderr: {}", stderr_str(&r1));
    assert!(r2.status.success(), "stderr: {}", stderr_str(&r2));
    let j1: JsonValue = serde_json::from_str(&stdout_str(&r1)).unwrap();
    let j2: JsonValue = serde_json::from_str(&stdout_str(&r2)).unwrap();
    assert_eq!(j1["stdout"], j2["stdout"]);
    assert_eq!(j1["fuel_limit"], 100000);

    // 2. `--mem-bytes` tight limit fails with `mem_exhausted`
    let alloc_prog = tmp.path().join("alloc.rs");
    fs::write(
        &alloc_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut v = Vec::new();
    let mut i = 0i64;
    while i < 2000 { v.push(i); i += 1; }
    Ok(())
}
"#,
    )
    .unwrap();
    let mem_fail = run_tine(&[
        "run",
        alloc_prog.to_str().unwrap(),
        "--mem-bytes",
        "256",
        "--json",
    ]);
    assert_eq!(mem_fail.status.code(), Some(1));
    let mem_json: JsonValue = serde_json::from_str(&stdout_str(&mem_fail)).unwrap();
    assert_eq!(mem_json["ok"], false);
    assert_eq!(mem_json["error"]["kind"], "mem_exhausted");

    // 3. `--timeout-ms` preempts infinite guest loop cleanly with `error.kind == "timeout"`
    let inf_prog = tmp.path().join("inf.rs");
    fs::write(
        &inf_prog,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let mut i = 0u64;
    loop {
        i = i.wrapping_add(1);
    }
}
"#,
    )
    .unwrap();
    let timeout_out = run_tine(&[
        "run",
        inf_prog.to_str().unwrap(),
        "--fuel-limit",
        "10000000000",
        "--timeout-ms",
        "25",
        "--json",
    ]);
    assert_eq!(timeout_out.status.code(), Some(1));
    assert_eq!(stderr_str(&timeout_out), "");
    let timeout_json: JsonValue = serde_json::from_str(&stdout_str(&timeout_out)).unwrap();
    assert_eq!(timeout_json["ok"], false);
    assert_eq!(timeout_json["error"]["kind"], "timeout");
    assert!(
        timeout_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("25 ms"),
        "unexpected timeout message: {}",
        timeout_json["error"]["message"]
    );
}

#[cfg(feature = "sim")]
#[test]
fn cli_run_pause_at_and_resume_bit_exact_with_work_vc_and_limit_boost() {
    let tmp = TestDir::new("pause_resume");

    // Create a real Git repo for `--vc up=git:<dir>`
    let git_dir = tmp.path().join("git_repo");
    fs::create_dir_all(&git_dir).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&git_dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-b", "main"]);
    fs::write(git_dir.join("seed.txt"), "v1\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "init"]);

    // Fixture with agents + transcript rules
    let fx_dir = tmp.path().join("fx");
    fs::create_dir_all(&fx_dir).unwrap();
    fs::write(
        fx_dir.join("fixture.json"),
        serde_json::to_string_pretty(&json!({
            "id": "pause_resume_e2e",
            "clock_seed": 5000,
            "rand_seed": 777,
            "transcript_initial": "[{\"id\":\"t0\",\"role\":\"user\",\"parts\":[{\"text\":\"start\"}]}]",
            "transcript_accept_propose": true,
            "agents": [{
                "prompt_contains": "worker",
                "found": true,
                "summary": "worker-done",
                "text": "ok",
                "status": "ok",
                "ok": true,
                "data": null
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    let prog = tmp.path().join("multi.rs");
    fs::write(
        &prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    // Pre-pause operations across clock, rand, agents, transcript, work, and git vc
    let t1 = cx.clock.now().await?;
    let r1 = cx.rand.u64().await?;
    let worker = cx.agents.spawn(Task::new("run worker task")).await?;
    cx.work.create_dir_all("sub").await?;
    cx.work.write("sub/pre.txt", &format!("pre:{t1}:{r1}")).await?;

    let mut updated = cx.transcript.read().await?;
    updated.push(TranscriptTurn::new(
        "t1",
        "assistant",
        vec![JsonValue::String("checkpoint".to_string())],
    ));
    let prop = cx.transcript.propose_edits(updated).await?;

    let tree = cx.vc.repo("up").await?.at("main@tip").await?;
    let rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "chg-pre".to_string(),
        expected_change_rev: String::new(),
        edits: vec![VcEdit {
            path: "seed.txt".to_string(),
            content: Some(b"v2-in-mem\n".to_vec()),
        }],
        description: "pre-pause edit".to_string(),
    }).await?;

    println!("before-pause:t1={t1}:r1={r1}:prop={}", prop.status);

    // Second `clock.now` is the pause point!
    let t2 = cx.clock.now().await?;
    let r2 = cx.rand.u64().await?;
    let joined = join_all(vec![worker]).await;
    let summary = match &joined[0] {
        Ok(rep) => rep.summary().to_string(),
        Err(e) => format!("err:{e}"),
    };
    let pre_work = cx.work.read_to_string("sub/pre.txt").await?;
    let post_vc_bytes = cx.vc.repo("up").await?.at(&rev.rev_id).await?.read("seed.txt").await?;
    let post_vc_matches = tine_std::hash::blake3(&post_vc_bytes) == tine_std::hash::blake3(b"v2-in-mem\n");
    let tr_after = cx.transcript.read().await?;
    cx.work.write("sub/post.txt", &format!("post:{t2}:{r2}:{summary}")).await?;

    // Burn enough fuel after pause so resuming without a fuel boost fails, while boosting succeeds!
    let mut acc = 0u64;
    let mut i = 0u64;
    while i < 8000 {
        acc = acc.wrapping_add(i);
        i += 1;
    }

    println!(
        "after-resume:t2={t2}:r2={r2}:agent={summary}:tr_len={}:pre={pre_work}:vc_ok={post_vc_matches}:acc={acc}",
        tr_after.len(),
    );
    Ok(())
}
"#,
    )
    .unwrap();

    // 1. Uninterrupted baseline run with generous fuel
    let unint_work = tmp.path().join("unint_work");
    let unint_out = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--fixture",
        fx_dir.to_str().unwrap(),
        "--vc",
        &format!("up=git:{}", git_dir.display()),
        "--work",
        unint_work.to_str().unwrap(),
        "--fuel-limit",
        "500000",
    ]);
    assert!(
        unint_out.status.success(),
        "uninterrupted run failed:\n{}",
        stderr_str(&unint_out)
    );
    let expected_stdout = stdout_str(&unint_out);
    assert!(expected_stdout.contains("before-pause:t1=5000:"));
    assert!(expected_stdout.contains("after-resume:t2=5001:"));
    assert!(expected_stdout.contains("vc_ok=true"));

    // 2. Paused run at `clock.now:2` with tight fuel budget (`25000` suffices up to pause, fails if unboosted)
    let snap_path = tmp.path().join("mid.snap");
    let paused_out = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--fixture",
        fx_dir.to_str().unwrap(),
        "--vc",
        &format!("up=git:{}", git_dir.display()),
        "--fuel-limit",
        "25000",
        "--pause-at",
        "clock.now:2",
        "--snapshot-out",
        snap_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        paused_out.status.code(),
        Some(3),
        "expected exit code 3 on pause, stdout:\n{}\nstderr:\n{}",
        stdout_str(&paused_out),
        stderr_str(&paused_out)
    );
    assert_eq!(stderr_str(&paused_out), "");
    let paused_json: JsonValue = serde_json::from_str(&stdout_str(&paused_out)).unwrap();
    assert_eq!(paused_json["ok"], false);
    assert_eq!(paused_json["paused"], true);
    assert!(paused_json.get("error").is_none());
    assert_eq!(paused_json["paused_at"]["capability"], "clock");
    assert_eq!(paused_json["paused_at"]["method"], "now");
    assert_eq!(paused_json["paused_at"]["occurrence"], 2);
    assert_eq!(paused_json["fuel_limit"], 25000);
    assert!(paused_json["fuel_used"].as_u64().unwrap() > 0);
    assert!(paused_json["bytecode_hash"].as_str().unwrap().starts_with("blake3:"));
    assert!(snap_path.is_file());
    assert!(tmp.path().join("mid.snap.host.json").is_file());

    // 3. Resuming WITHOUT fuel boost hits `fuel_exhausted`
    let unboosted_res = run_tine(&[
        "resume",
        prog.to_str().unwrap(),
        snap_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(unboosted_res.status.code(), Some(1));
    let unboosted_json: JsonValue = serde_json::from_str(&stdout_str(&unboosted_res)).unwrap();
    assert_eq!(unboosted_json["error"]["kind"], "fuel_exhausted");

    // 4. Resuming WITH `--fuel-limit 500000` succeeds with BIT-EXACT stdout and `cx.work` files!
    let resumed_work = tmp.path().join("resumed_work");
    let resumed_out = run_tine(&[
        "resume",
        prog.to_str().unwrap(),
        snap_path.to_str().unwrap(),
        "--fuel-limit",
        "500000",
        "--work",
        resumed_work.to_str().unwrap(),
    ]);
    assert!(
        resumed_out.status.success(),
        "resume failed:\n{}",
        stderr_str(&resumed_out)
    );
    assert_eq!(stdout_str(&resumed_out), expected_stdout);
    assert_eq!(
        fs::read_to_string(resumed_work.join("sub/pre.txt")).unwrap(),
        fs::read_to_string(unint_work.join("sub/pre.txt")).unwrap()
    );
    assert_eq!(
        fs::read_to_string(resumed_work.join("sub/post.txt")).unwrap(),
        fs::read_to_string(unint_work.join("sub/post.txt")).unwrap()
    );

    // 5. Source drift between pause and resume fails with bytecode hash mismatch
    let edited_prog = tmp.path().join("edited.rs");
    fs::write(
        &edited_prog,
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { println!(\"drift\"); Ok(()) }\n",
    )
    .unwrap();
    let drift_out = run_tine(&[
        "resume",
        edited_prog.to_str().unwrap(),
        snap_path.to_str().unwrap(),
    ]);
    assert_eq!(drift_out.status.code(), Some(1));
    assert!(stderr_str(&drift_out).contains("bytecode hash mismatch"));

    // 6. Git HEAD drift on mounted `--vc git:<dir>` fails cleanly on resume
    fs::write(git_dir.join("seed.txt"), "v2-disk\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "disk drift"]);
    let git_drift_out = run_tine(&[
        "resume",
        prog.to_str().unwrap(),
        snap_path.to_str().unwrap(),
        "--fuel-limit",
        "500000",
    ]);
    assert_eq!(git_drift_out.status.code(), Some(1));
    assert!(stderr_str(&git_drift_out).contains("HEAD drifted"));
}

#[cfg(feature = "sim")]
#[test]
fn cli_run_pause_at_and_resume_with_cow_overlay() {
    let tmp = TestDir::new("pause_overlay");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("base.txt"), "base-v1").unwrap();
    fs::write(repo_dir.join("remove.txt"), "bye").unwrap();

    let prog = tmp.path().join("ov_pause.rs");
    fs::write(
        &prog,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let b = cx.work.read_to_string("base.txt").await?;
    cx.work.write("base.txt", &format!("{b}+pre")).await?;
    cx.work.remove_file("remove.txt").await?;
    let t = cx.clock.now().await?;
    let mid = cx.work.read_to_string("base.txt").await?;
    cx.work.write("added.txt", &format!("{mid}+post@{t}")).await?;
    println!("ov:{mid}:{t}");
    Ok(())
}
"#,
    )
    .unwrap();

    let snap = tmp.path().join("ov.snap");
    let pause_out = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--repo",
        repo_dir.to_str().unwrap(),
        "--overlay",
        "--pause-at",
        "clock.now:1",
        "--snapshot-out",
        snap.to_str().unwrap(),
    ]);
    assert_eq!(pause_out.status.code(), Some(3));
    assert!(tmp.path().join("ov.snap.blobs").is_dir());

    let work_out = tmp.path().join("work_out");
    let resume_out = run_tine(&[
        "resume",
        prog.to_str().unwrap(),
        snap.to_str().unwrap(),
        "--work",
        work_out.to_str().unwrap(),
    ]);
    assert!(
        resume_out.status.success(),
        "resume overlay failed: {}",
        stderr_str(&resume_out)
    );
    assert_eq!(stdout_str(&resume_out), "ov:base-v1+pre:1700000000000\n");
    assert_eq!(
        fs::read_to_string(work_out.join("base.txt")).unwrap(),
        "base-v1+pre"
    );
    assert_eq!(
        fs::read_to_string(work_out.join("added.txt")).unwrap(),
        "base-v1+pre+post@1700000000000"
    );
    assert!(!work_out.join("remove.txt").exists());
    // Original repo remains untouched!
    assert_eq!(
        fs::read_to_string(repo_dir.join("base.txt")).unwrap(),
        "base-v1"
    );
    assert!(repo_dir.join("remove.txt").is_file());
}

#[cfg(not(feature = "sim"))]
#[test]
fn cli_no_sim_pause_exits_3_and_resume_reports_clear_error() {
    let tmp = TestDir::new("no_sim_pause");
    let prog = tmp.path().join("clk.rs");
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
    let snap = tmp.path().join("nosim.snap");
    let pause_out = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--pause-at",
        "clock.now:1",
        "--snapshot-out",
        snap.to_str().unwrap(),
    ]);
    assert_eq!(pause_out.status.code(), Some(3));
    assert!(snap.is_file());

    let resume_out = run_tine(&["resume", prog.to_str().unwrap(), snap.to_str().unwrap()]);
    assert_eq!(resume_out.status.code(), Some(1));
    assert!(stderr_str(&resume_out).contains("sim"));
}

#[test]
fn cli_serve_config_preserves_max_frame_bytes_unless_overridden() {
    let tmp = TestDir::new("serve_cfg_frame_limit");
    let cfg_path = tmp.path().join("server.json");
    fs::write(
        &cfg_path,
        r#"{
  "frame_limits": {
    "max_frame_bytes": 128
  }
}"#,
    )
    .unwrap();

    // 1. `--config` alone preserves `frame_limits.max_frame_bytes = 128`
    let mut child = Command::new(tine_bin())
        .args(["serve", "--config", cfg_path.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tine serve --config");

    {
        let child_stdin = child.stdin.take().unwrap();
        let child_stdout = child.stdout.take().unwrap();
        let mut writer = BufWriter::new(child_stdin);
        let mut reader = BufReader::new(child_stdout);
        let codec = FrameCodec::default();

        codec.client_handshake(&mut reader, &mut writer).unwrap();
        codec
            .write_frame(
                &mut writer,
                &json!({"op": "check", "source": "a".repeat(256)}),
                &[],
            )
            .unwrap();
    }
    let status = child.wait().unwrap();
    assert!(!status.success(), "expected config 128-byte limit to reject 256+ byte frame");

    // 2. Explicit `--max-frame-bytes` overrides `frame_limits.max_frame_bytes` from `--config`
    let mut child_override = Command::new(tine_bin())
        .args([
            "serve",
            "--config",
            cfg_path.to_str().unwrap(),
            "--max-frame-bytes",
            "65536",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tine serve --config --max-frame-bytes");

    {
        let child_stdin = child_override.stdin.take().unwrap();
        let child_stdout = child_override.stdout.take().unwrap();
        let mut writer = BufWriter::new(child_stdin);
        let mut reader = BufReader::new(child_stdout);
        let codec = FrameCodec::default();

        codec.client_handshake(&mut reader, &mut writer).unwrap();
        let valid_src = format!(
            "use tine_std::prelude::*;\n// {}\npub async fn run(_cx: Cx) -> Result<()> {{ Ok(()) }}\n",
            "pad_".repeat(64)
        );
        codec
            .write_frame(&mut writer, &json!({"op": "check", "source": valid_src}), &[])
            .unwrap();
        let reply = codec.read_frame(&mut reader).unwrap();
        assert_eq!(reply.header["ok"], true, "reply: {}", reply.header);
    }
    let override_status = child_override.wait().unwrap();
    assert!(
        override_status.success(),
        "expected serve with --max-frame-bytes override to exit 0, got {override_status}"
    );
}

#[cfg(feature = "sim")]
#[test]
fn cli_run_overlay_store_rel_pause_and_resume_from_different_cwd() {
    let tmp = TestDir::new("overlay_rel_cwd");
    let run_dir = tmp.path().join("run_cwd");
    let other_cwd = tmp.path().join("other_cwd");
    fs::create_dir_all(run_dir.join("repo")).unwrap();
    fs::create_dir_all(&other_cwd).unwrap();
    fs::write(run_dir.join("repo/base.txt"), "base-v1").unwrap();

    let prog_abs = run_dir.join("ov_rel.rs");
    fs::write(
        &prog_abs,
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let b = cx.work.read_to_string("base.txt").await?;
    cx.work.write("base.txt", &format!("{b}+pre")).await?;
    let t = cx.clock.now().await?;
    cx.work.write("after.txt", &format!("t={t}")).await?;
    println!("ov:{b}:{t}");
    Ok(())
}
"#,
    )
    .unwrap();

    // Pause in `run_dir` using relative `--overlay-store rel_store` and relative `--snapshot-out snaps/mid.snap`
    let pause_out = Command::new(tine_bin())
        .current_dir(&run_dir)
        .args([
            "run",
            "ov_rel.rs",
            "--repo",
            "repo",
            "--overlay",
            "--overlay-store",
            "rel_store",
            "--pause-at",
            "clock.now:1",
            "--snapshot-out",
            "snaps/mid.snap",
        ])
        .output()
        .expect("spawn tine run");
    assert_eq!(
        pause_out.status.code(),
        Some(3),
        "expected pause exit 3, stderr: {}",
        stderr_str(&pause_out)
    );

    let snap_abs = run_dir.join("snaps/mid.snap");
    let sidecar_abs = run_dir.join("snaps/mid.snap.host.json");
    let sidecar_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(&sidecar_abs).unwrap()).unwrap();
    let persisted_store = PathBuf::from(sidecar_json["overlay_store_dir"].as_str().unwrap());
    assert!(
        persisted_store.is_absolute(),
        "expected absolute overlay_store_dir in sidecar, got {:?}",
        persisted_store
    );
    assert_eq!(
        fs::canonicalize(&persisted_store).unwrap(),
        fs::canonicalize(run_dir.join("rel_store")).unwrap()
    );

    // Resume from `other_cwd` (different working directory)
    let work_out = tmp.path().join("work_out");
    let resume_out = Command::new(tine_bin())
        .current_dir(&other_cwd)
        .args([
            "resume",
            prog_abs.to_str().unwrap(),
            snap_abs.to_str().unwrap(),
            "--work",
            work_out.to_str().unwrap(),
        ])
        .output()
        .expect("spawn tine resume from other_cwd");
    assert!(
        resume_out.status.success(),
        "resume from different cwd failed:\n{}",
        stderr_str(&resume_out)
    );
    assert_eq!(stdout_str(&resume_out), "ov:base-v1:1700000000000\n");
    assert_eq!(
        fs::read_to_string(work_out.join("base.txt")).unwrap(),
        "base-v1+pre"
    );
    assert_eq!(
        fs::read_to_string(work_out.join("after.txt")).unwrap(),
        "t=1700000000000"
    );

    // Also verify sidecar-relative fallback if `.host.json` stores a relative `overlay_store_dir`
    let mut rel_sidecar = sidecar_json;
    rel_sidecar["overlay_store_dir"] = JsonValue::String("../rel_store".to_string());
    fs::write(
        &sidecar_abs,
        serde_json::to_string_pretty(&rel_sidecar).unwrap(),
    )
    .unwrap();
    let work_out_rel = tmp.path().join("work_out_rel");
    let resume_rel_out = Command::new(tine_bin())
        .current_dir(&other_cwd)
        .args([
            "resume",
            prog_abs.to_str().unwrap(),
            snap_abs.to_str().unwrap(),
            "--work",
            work_out_rel.to_str().unwrap(),
        ])
        .output()
        .expect("spawn tine resume with sidecar-relative store");
    assert!(
        resume_rel_out.status.success(),
        "resume with sidecar-relative store failed:\n{}",
        stderr_str(&resume_rel_out)
    );
    assert_eq!(stdout_str(&resume_rel_out), "ov:base-v1:1700000000000\n");
    assert_eq!(
        fs::read_to_string(work_out_rel.join("base.txt")).unwrap(),
        "base-v1+pre"
    );
}

#[test]
fn cli_check_json_precheck_errors_and_replay_json_flags() {
    let tmp = TestDir::new("json_precheck_and_replay");

    // 1. `tine check --json` on missing file -> JSON on stdout, empty stderr, exit 1
    let missing_file = tmp.path().join("does_not_exist.rs");
    let check_missing = run_tine(&["check", missing_file.to_str().unwrap(), "--json"]);
    assert_eq!(check_missing.status.code(), Some(1));
    assert_eq!(stderr_str(&check_missing), "");
    let missing_json: JsonValue = serde_json::from_str(&stdout_str(&check_missing)).unwrap();
    assert_eq!(missing_json["ok"], false);
    assert!(missing_json["error"].as_str().unwrap().contains("failed to read"));
    assert_eq!(missing_json["diagnostics"].as_array().unwrap().len(), 0);
    assert!(missing_json["bytecode_hash"].is_null());

    // 2. `tine check --json` on invalid `--profile` -> JSON on stdout, empty stderr, exit 1
    let prog = tmp.path().join("ok.rs");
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
    let check_bad_prof = run_tine(&[
        "check",
        prog.to_str().unwrap(),
        "--profile",
        "not-a-profile",
        "--json",
    ]);
    assert_eq!(check_bad_prof.status.code(), Some(1));
    assert_eq!(stderr_str(&check_bad_prof), "");
    let prof_json: JsonValue = serde_json::from_str(&stdout_str(&check_bad_prof)).unwrap();
    assert_eq!(prof_json["ok"], false);
    assert!(prof_json["error"].as_str().unwrap().contains("wot-ro"));
    assert_eq!(prof_json["diagnostics"].as_array().unwrap().len(), 0);
    assert!(prof_json["bytecode_hash"].is_null());

    // 3. `tine check --json` on missing `--lib-dir` -> JSON on stdout, empty stderr, exit 1
    let check_bad_lib = run_tine(&[
        "check",
        prog.to_str().unwrap(),
        "--lib-dir",
        tmp.path().join("no_libs").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(check_bad_lib.status.code(), Some(1));
    assert_eq!(stderr_str(&check_bad_lib), "");
    let lib_json: JsonValue = serde_json::from_str(&stdout_str(&check_bad_lib)).unwrap();
    assert_eq!(lib_json["ok"], false);
    assert!(!lib_json["error"].as_str().unwrap().is_empty());
    assert_eq!(lib_json["diagnostics"].as_array().unwrap().len(), 0);

    // 4. `tine replay --json` with canonical `--fuel-limit` / `--mem-bytes` and aliases `--fuel` / `--mem`
    let log_path = tmp.path().join("run.jsonl");
    let rec = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--profile",
        "pure",
        "--record",
        log_path.to_str().unwrap(),
    ]);
    assert!(rec.status.success(), "stderr: {}", stderr_str(&rec));

    let rep_canon = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--fuel-limit",
        "100000",
        "--mem-bytes",
        "1048576",
        "--json",
    ]);
    assert!(
        rep_canon.status.success(),
        "replay --json failed: {}",
        stderr_str(&rep_canon)
    );
    assert_eq!(stderr_str(&rep_canon), "");
    let rep_json: JsonValue = serde_json::from_str(&stdout_str(&rep_canon)).unwrap();
    assert_eq!(rep_json["ok"], true);
    assert_eq!(rep_json["stdout"], "t=1700000000000\n");
    assert_eq!(rep_json["stderr"], "");
    assert_eq!(rep_json["fuel_limit"], 100000);
    assert!(rep_json["fuel_used"].as_u64().unwrap() > 0);
    assert!(rep_json["peak_memory_bytes"].is_u64());
    assert!(rep_json["bytecode_hash"].as_str().unwrap().starts_with("blake3:"));
    assert!(rep_json.get("error").is_none());

    // Backward-compatible `--fuel` / `--mem` aliases
    let rep_alias = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--fuel",
        "100000",
        "--mem",
        "1048576",
        "--json",
    ]);
    assert!(rep_alias.status.success());
    let rep_alias_json: JsonValue = serde_json::from_str(&stdout_str(&rep_alias)).unwrap();
    assert_eq!(rep_alias_json["ok"], true);
    assert_eq!(rep_alias_json["fuel_limit"], 100000);

    // Fuel exhaustion during `tine replay --json`
    let rep_low_fuel = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--fuel-limit",
        "5",
        "--json",
    ]);
    assert_eq!(rep_low_fuel.status.code(), Some(1));
    assert_eq!(stderr_str(&rep_low_fuel), "");
    let low_json: JsonValue = serde_json::from_str(&stdout_str(&rep_low_fuel)).unwrap();
    assert_eq!(low_json["ok"], false);
    assert_eq!(low_json["error"]["kind"], "fuel_exhausted");
    assert_eq!(low_json["error"]["limit_kind"], "fuel_exhausted");
    assert_eq!(low_json["fuel_limit"], 5);

    // Pre-execution replay errors with `--json` emit clean JSON on stdout
    let rep_missing = run_tine(&[
        "replay",
        missing_file.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rep_missing.status.code(), Some(1));
    assert_eq!(stderr_str(&rep_missing), "");
    let rep_missing_json: JsonValue = serde_json::from_str(&stdout_str(&rep_missing)).unwrap();
    assert_eq!(rep_missing_json["ok"], false);
    assert_eq!(rep_missing_json["error"]["kind"], "cli");
    assert!(!rep_missing_json["error"]["message"].as_str().unwrap().is_empty());

    let rep_strict_err = run_tine(&[
        "replay",
        prog.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--profile",
        "local",
        "--strict",
        "--json",
    ]);
    assert_eq!(rep_strict_err.status.code(), Some(1));
    assert_eq!(stderr_str(&rep_strict_err), "");
    let strict_json: JsonValue = serde_json::from_str(&stdout_str(&rep_strict_err)).unwrap();
    assert_eq!(strict_json["ok"], false);
    assert_eq!(strict_json["error"]["kind"], "cli");
    assert!(strict_json["error"]["message"].as_str().unwrap().contains("profile"));
}

#[test]
fn cli_timeout_ms_overflow_rejected_cleanly_without_panic() {
    let tmp = TestDir::new("timeout_overflow");
    let prog = tmp.path().join("ok.rs");
    fs::write(
        &prog,
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { Ok(()) }\n",
    )
    .unwrap();

    let human = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--timeout-ms",
        "18446744073709551615",
    ]);
    assert_eq!(human.status.code(), Some(1));
    let err = stderr_str(&human);
    assert!(err.contains("timeout"), "stderr: {err}");
    assert!(!err.contains("panicked"), "stderr: {err}");

    let json_out = run_tine(&[
        "run",
        prog.to_str().unwrap(),
        "--timeout-ms",
        "18446744073709551615",
        "--json",
    ]);
    assert_eq!(json_out.status.code(), Some(1));
    assert_eq!(stderr_str(&json_out), "");
    let parsed: JsonValue = serde_json::from_str(&stdout_str(&json_out)).unwrap();
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["error"]["kind"], "cli");
    assert!(parsed["error"]["message"].as_str().unwrap().contains("timeout"));

    #[cfg(feature = "sim")]
    {
        let dummy_snap = tmp.path().join("unused.snap");
        let res_json_out = run_tine(&[
            "resume",
            prog.to_str().unwrap(),
            dummy_snap.to_str().unwrap(),
            "--timeout-ms",
            "18446744073709551615",
            "--json",
        ]);
        assert_eq!(res_json_out.status.code(), Some(1));
        assert_eq!(stderr_str(&res_json_out), "");
        let res_parsed: JsonValue = serde_json::from_str(&stdout_str(&res_json_out)).unwrap();
        assert_eq!(res_parsed["ok"], false);
        assert_eq!(res_parsed["error"]["kind"], "cli");
        assert!(
            res_parsed["error"]["message"]
                .as_str()
                .unwrap()
                .contains("timeout")
        );
    }
}
