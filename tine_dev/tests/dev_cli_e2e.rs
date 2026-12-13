#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value as JsonValue;
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_proto::CapProfile;
use tine_dev::FixtureJsonEnvelope;
use tine_snap::write_replay_jsonl;
use tine_std::host::SimHost;
use tine_vm::{Vm, VmLimits, VmOutcome};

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
            let candidate = base.join(format!("tine_dev_cli_e2e_{label}_{pid}_{seq}"));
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

fn tine_dev_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tine-dev")
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn run_tine_dev(args: &[&str]) -> Output {
    Command::new(tine_dev_bin())
        .args(args)
        .output()
        .expect("failed to execute tine-dev binary")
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

fn record_fixture_log(fixture_dir: &Path, solution_path: &Path) -> (String, String) {
    let raw_fx = fs::read_to_string(fixture_dir.join("fixture.json")).unwrap();
    let sim_fixture = FixtureJsonEnvelope::from_json_str(&raw_fx).unwrap().sim;
    let allow_exec = sim_fixture.allow_exec;
    let sim_host = SimHost::new(fixture_dir.join("repo"), sim_fixture).unwrap();

    let src = fs::read_to_string(solution_path).unwrap();
    let checked = check_source(&src, CheckOptions::local());
    assert!(!checked.has_errors(), "{}", checked.render("solution.rs"));
    let module = compile_program(&checked.program).unwrap();

    let mut vm =
        Vm::new_with_profile(module, CapProfile::LOCAL, allow_exec, VmLimits::default()).unwrap();
    let outcome = vm.run_with_backend(&sim_host);
    assert!(
        matches!(outcome, VmOutcome::Finished(_)),
        "unexpected VM outcome: {outcome:?}"
    );

    let jsonl = write_replay_jsonl(&sim_host.take_log()).unwrap();
    (vm.stdout, jsonl)
}

#[test]
fn dev_cli_ifgen_check_write_and_profile_wot_ro() {
    let ws = workspace_root();

    // 1. Live workspace must be up to date
    let check_ok = run_tine_dev(&["ifgen", "--workspace", ws.to_str().unwrap(), "--check"]);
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
    fs::write(
        fake_ws.join("tine_check/src/generated_caps.rs"),
        "// stale\n",
    )
    .unwrap();

    let stale_check = run_tine_dev(&["ifgen", "--workspace", fake_ws.to_str().unwrap(), "--check"]);
    assert_eq!(stale_check.status.code(), Some(1));

    let write_out = run_tine_dev(&["ifgen", "--workspace", fake_ws.to_str().unwrap(), "--write"]);
    assert!(
        write_out.status.success(),
        "ifgen --write failed: {}",
        stderr_str(&write_out)
    );

    let recheck = run_tine_dev(&["ifgen", "--workspace", fake_ws.to_str().unwrap(), "--check"]);
    assert!(
        recheck.status.success(),
        "ifgen recheck failed: {}",
        stderr_str(&recheck)
    );

    // 3. `--profile wot-ro` renders Wot read-only docs without `cx.repo`, `commit`, or `submit`
    let doc_out = tmp.path().join("wot_ro_doc.md");
    let prof_stdout = run_tine_dev(&[
        "ifgen",
        "--workspace",
        ws.to_str().unwrap(),
        "--profile",
        "wot-ro",
    ]);
    assert!(
        prof_stdout.status.success(),
        "ifgen --profile wot-ro failed: {}",
        stderr_str(&prof_stdout)
    );
    let doc = stdout_str(&prof_stdout);
    assert!(doc.contains("Profile: `wot-ro`"));
    assert!(doc.contains("| `cx.vc` |"));
    assert!(!doc.contains("| `cx.repo` |"));
    assert!(!doc.contains("pub async fn commit("));
    assert!(!doc.contains("pub async fn submit("));
    assert!(!doc.contains("### `VcEdit`"));

    let prof_file = run_tine_dev(&[
        "ifgen",
        "--workspace",
        ws.to_str().unwrap(),
        "--profile",
        "wot-ro",
        "--out",
        doc_out.to_str().unwrap(),
    ]);
    assert!(
        prof_file.status.success(),
        "ifgen --profile wot-ro --out failed: {}",
        stderr_str(&prof_file)
    );
    assert_eq!(fs::read_to_string(&doc_out).unwrap(), doc);
}

#[test]
fn dev_cli_oracle_on_fixture_and_log_and_replay_oracle() {
    let ws = workspace_root();
    let fixture_dir = ws.join("fixtures/task_01_sql_audit");
    let solution = fixture_dir.join("solution.rs");

    // 1. `tine-dev oracle --fixture`
    let sim_out = run_tine_dev(&[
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

    // 2. Generate replay log using Vm + SimHost directly (without invoking `tine`)
    let tmp = TestDir::new("oracle_log");
    let log_path = tmp.path().join("oracle.jsonl");
    let (expected_stdout, jsonl) = record_fixture_log(&fixture_dir, &solution);
    fs::write(&log_path, jsonl).unwrap();

    // 3. `tine-dev oracle --log --json`
    let log_out = run_tine_dev(&[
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

    // 4. `tine-dev replay --oracle` verifies bit-exact parity against rustc
    let oracle_replay = run_tine_dev(&[
        "replay",
        solution.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--oracle",
    ]);
    assert!(
        oracle_replay.status.success(),
        "tine-dev replay --oracle failed, stderr:\n{}",
        stderr_str(&oracle_replay)
    );
    assert_eq!(stdout_str(&oracle_replay), expected_stdout);
    assert!(stderr_str(&oracle_replay).contains("oracle parity: OK"));

    // 5. `tine-dev replay --verbose` (without --oracle)
    let replay_out = run_tine_dev(&[
        "replay",
        solution.to_str().unwrap(),
        "--log",
        log_path.to_str().unwrap(),
        "--verbose",
    ]);
    assert!(
        replay_out.status.success(),
        "tine-dev replay failed, stderr:\n{}",
        stderr_str(&replay_out)
    );
    assert_eq!(stdout_str(&replay_out), expected_stdout);
}

#[test]
fn dev_cli_bench_on_fixture_dir_writes_reports() {
    let ws = workspace_root();
    let tmp = TestDir::new("bench");
    let suite_dir = tmp.path().join("fixtures");
    copy_dir_all(
        &ws.join("fixtures/task_01_sql_audit"),
        &suite_dir.join("task_01_sql_audit"),
    );

    let md_out = tmp.path().join("report.md");
    let json_out = tmp.path().join("report.json");

    let bench_out = run_tine_dev(&[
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
        "tine-dev bench failed:\n{}",
        stderr_str(&bench_out)
    );
    let stdout_md = stdout_str(&bench_out);
    assert!(stdout_md.contains("## Runner Summary"));
    assert!(stdout_md.contains("task_01_sql_audit"));

    let written_md = fs::read_to_string(&md_out).unwrap();
    assert_eq!(written_md, stdout_md);

    let written_json: JsonValue =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    assert_eq!(written_json["total_tasks"], 1);
    assert_eq!(written_json["include_rustc"], false);
}

#[test]
fn dev_cli_oracle_standalone_and_bench_strict_failure_exit_code() {
    let tmp = TestDir::new("oracle_bench_edges");

    // 1. Standalone `tine-dev oracle` (neither --fixture nor --log)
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
    let oracle_out = run_tine_dev(&["oracle", standalone.to_str().unwrap()]);
    assert!(
        oracle_out.status.success(),
        "standalone oracle failed: {}",
        stderr_str(&oracle_out)
    );
    assert!(stdout_str(&oracle_out).contains("parity: OK"));

    // 2. Failing task in `tine-dev bench`: non-strict exits 0 with warning, `--strict` exits 1
    let ws = workspace_root();
    let bad_suite = tmp.path().join("bad_suite");
    let task_dir = bad_suite.join("task_01_sql_audit");
    copy_dir_all(&ws.join("fixtures/task_01_sql_audit"), &task_dir);
    fs::write(
        task_dir.join("solution.rs"),
        "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { println!(\"wrong\"); Ok(()) }\n",
    )
    .unwrap();

    let non_strict = run_tine_dev(&[
        "bench",
        "--fixtures",
        bad_suite.to_str().unwrap(),
        "--skip-rustc",
    ]);
    assert!(non_strict.status.success());
    assert!(stderr_str(&non_strict).contains("bench warning"));

    let strict = run_tine_dev(&[
        "bench",
        "--fixtures",
        bad_suite.to_str().unwrap(),
        "--skip-rustc",
        "--strict",
    ]);
    assert_eq!(strict.status.code(), Some(1));
}

#[test]
fn dev_cli_fixture_envelope_and_vc_demo_oracle_and_version() {
    let ws = workspace_root();

    // 1. Version bump matches 0.2.0
    let ver_out = run_tine_dev(&["--version"]);
    assert!(ver_out.status.success());
    assert!(
        stdout_str(&ver_out).contains("0.2.0"),
        "expected 0.2.0 in version output, got: {}",
        stdout_str(&ver_out)
    );

    // 2. FixtureJsonEnvelope accepts benchmark `checker` and `task_vc_demo` while denying typos
    let sql_raw = fs::read_to_string(ws.join("fixtures/task_01_sql_audit/fixture.json")).unwrap();
    let sql_env = FixtureJsonEnvelope::from_json_str(&sql_raw).unwrap();
    assert!(sql_env.checker.is_some());
    assert_eq!(sql_env.sim.id, "task_01_sql_audit");

    let vc_raw = fs::read_to_string(ws.join("fixtures/task_vc_demo/fixture.json")).unwrap();
    let vc_env = FixtureJsonEnvelope::from_json_str(&vc_raw).unwrap();
    assert!(vc_env.checker.is_none());
    assert_eq!(vc_env.sim.id, "task_vc_demo");

    let bad_err = FixtureJsonEnvelope::from_json_str(r#"{"id":"x","unknown_typo":true}"#).unwrap_err();
    assert!(
        bad_err.to_string().contains("unknown field"),
        "unexpected error: {bad_err}"
    );

    // 3. `tine-dev oracle` succeeds on `fixtures/task_vc_demo`
    let vc_oracle = run_tine_dev(&[
        "oracle",
        ws.join("fixtures/task_vc_demo/task.rs").to_str().unwrap(),
        "--fixture",
        ws.join("fixtures/task_vc_demo").to_str().unwrap(),
    ]);
    assert!(
        vc_oracle.status.success(),
        "oracle on task_vc_demo failed:\n{}",
        stderr_str(&vc_oracle)
    );
    assert!(stdout_str(&vc_oracle).contains("parity: OK"));
}
