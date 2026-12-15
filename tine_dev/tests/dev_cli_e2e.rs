#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value as JsonValue;
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_proto::CapProfile;
use tine_dev::{CheckerContentSpec, CheckerSpec, FixtureJsonEnvelope, validate_fixtures_path};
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
    let sim_fixture = FixtureJsonEnvelope::from_dir(fixture_dir).unwrap().sim;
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
    assert_eq!(written_json["target_check"]["overall_passed"], true);
    assert!(written_json.get("section7_target").is_none());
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

    // 1. Version output matches workspace package version
    let expected_ver = env!("CARGO_PKG_VERSION");
    let ver_out = run_tine_dev(&["--version"]);
    assert!(ver_out.status.success());
    assert!(
        stdout_str(&ver_out).contains(expected_ver),
        "expected {expected_ver} in version output, got: {}",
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

#[test]
fn dev_cli_fixture_validate_root_single_and_file() {
    let ws = workspace_root();
    let fixtures_dir = ws.join("fixtures");

    // 1. Validate entire `fixtures/` root (all 55 benchmark fixtures + `task_vc_demo`)
    let root_out = run_tine_dev(&[
        "fixture",
        "validate",
        fixtures_dir.to_str().unwrap(),
        "--check-source",
    ]);
    assert!(
        root_out.status.success(),
        "fixture validate fixtures failed:\n{}",
        stderr_str(&root_out)
    );
    assert!(
        stdout_str(&root_out).contains("validated 56 fixtures cleanly"),
        "unexpected summary: {}",
        stdout_str(&root_out)
    );

    // 2. `--json` output across `fixtures/` includes all 55 task_* + task_vc_demo
    let json_out = run_tine_dev(&[
        "fixture",
        "validate",
        fixtures_dir.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        json_out.status.success(),
        "fixture validate --json failed:\n{}",
        stderr_str(&json_out)
    );
    let parsed: JsonValue = serde_json::from_str(&stdout_str(&json_out)).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["total"], 56);
    assert_eq!(parsed["valid"], 56);
    assert_eq!(parsed["invalid"], 0);
    let entries = parsed["fixtures"].as_array().unwrap();
    let task_count = entries
        .iter()
        .filter(|e| {
            e["name"]
                .as_str()
                .is_some_and(|n| n.starts_with("task_") && n != "task_vc_demo")
        })
        .count();
    assert_eq!(task_count, 55);
    assert!(
        entries
            .iter()
            .any(|e| e["name"] == "task_vc_demo" && e["has_repo"] == false && e["ok"] == true)
    );

    // 3. Validate a single fixture directory (`task_01_sql_audit` and `task_vc_demo`)
    let single_dir = ws.join("fixtures/task_01_sql_audit");
    let single_out = run_tine_dev(&["fixture", "validate", single_dir.to_str().unwrap()]);
    assert!(
        single_out.status.success(),
        "single dir validate failed:\n{}",
        stderr_str(&single_out)
    );
    assert!(stdout_str(&single_out).contains("validated 1 fixture cleanly"));

    let vc_dir = ws.join("fixtures/task_vc_demo");
    let vc_out = run_tine_dev(&["fixture", "validate", vc_dir.to_str().unwrap()]);
    assert!(
        vc_out.status.success(),
        "task_vc_demo validate failed:\n{}",
        stderr_str(&vc_out)
    );

    // 4. Validate a single `fixture.json` file directly
    let single_file = single_dir.join("fixture.json");
    let file_out = run_tine_dev(&["fixture", "validate", single_file.to_str().unwrap()]);
    assert!(
        file_out.status.success(),
        "single file validate failed:\n{}",
        stderr_str(&file_out)
    );
    assert!(stdout_str(&file_out).contains("validated 1 fixture cleanly"));
}

#[test]
fn dev_cli_fixture_validate_rejects_malformed_missing_solution_and_unsafe_paths() {
    let ws = workspace_root();
    let tmp = TestDir::new("fixture_validate_errors");

    // 1. Reject unknown field typo in `fixture.json` (`deny_unknown_fields`)
    let bad_typo_dir = tmp.path().join("bad_typo");
    copy_dir_all(&ws.join("fixtures/task_01_sql_audit"), &bad_typo_dir);
    fs::write(
        bad_typo_dir.join("fixture.json"),
        r#"{"id":"bad_typo","unknown_typo_field":123}"#,
    )
    .unwrap();
    let typo_out = run_tine_dev(&["fixture", "validate", bad_typo_dir.to_str().unwrap()]);
    assert_eq!(typo_out.status.code(), Some(1));
    assert!(
        stderr_str(&typo_out).contains("unknown field"),
        "expected deny_unknown_fields error, got:\n{}",
        stderr_str(&typo_out)
    );

    // Also reject typo inside `checker` block
    let bad_checker_file = tmp.path().join("bad_checker.json");
    fs::write(
        &bad_checker_file,
        r#"{"id":"x","checker":{"stdout_contains":[],"bogus_checker_key":true}}"#,
    )
    .unwrap();
    let checker_out = run_tine_dev(&["fixture", "validate", bad_checker_file.to_str().unwrap()]);
    assert_eq!(checker_out.status.code(), Some(1));
    assert!(stderr_str(&checker_out).contains("unknown field"));

    // 2. Reject missing `solution.rs` in single fixture dir AND inside root directory scan
    let missing_sol_dir = tmp.path().join("missing_sol_root").join("task_99_missing");
    copy_dir_all(&ws.join("fixtures/task_01_sql_audit"), &missing_sol_dir);
    fs::remove_file(missing_sol_dir.join("solution.rs")).unwrap();

    let missing_single = run_tine_dev(&["fixture", "validate", missing_sol_dir.to_str().unwrap()]);
    assert_eq!(missing_single.status.code(), Some(1));
    assert!(
        stderr_str(&missing_single).contains("missing solution.rs"),
        "expected missing solution.rs error, got:\n{}",
        stderr_str(&missing_single)
    );

    let missing_root = run_tine_dev(&[
        "fixture",
        "validate",
        tmp.path().join("missing_sol_root").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(missing_root.status.code(), Some(1));
    let missing_json: JsonValue = serde_json::from_str(&stdout_str(&missing_root)).unwrap();
    assert_eq!(missing_json["ok"], false);
    assert_eq!(missing_json["invalid"], 1);
    assert!(
        missing_json["fixtures"][0]["errors"][0]
            .as_str()
            .unwrap()
            .contains("missing solution.rs")
    );

    // 3. Reject unsafe `vc.repos.*.revisions` traversal paths (`../escape`, `/etc/passwd`, `a\b`)
    for bad_path in ["../escape", "/etc/passwd", r"src\win.rs", "bad\u{0000}nul"] {
        let vc_json = serde_json::json!({
            "id": "bad_vc",
            "category": "vc_demo",
            "vc": {
                "repos": {
                    "app": {
                        "revisions": {
                            "main@tip": {
                                bad_path: "fn bad() {}\n"
                            }
                        }
                    }
                }
            }
        });
        let vc_file = tmp.path().join("bad_vc.json");
        fs::write(&vc_file, serde_json::to_string_pretty(&vc_json).unwrap()).unwrap();
        let vc_out = run_tine_dev(&["fixture", "validate", vc_file.to_str().unwrap()]);
        assert_eq!(
            vc_out.status.code(),
            Some(1),
            "expected failure for unsafe vc revision path {bad_path:?}, stdout:\n{}",
            stdout_str(&vc_out)
        );
        assert!(
            stderr_str(&vc_out).contains("vc.repos.app.revisions.main@tip"),
            "expected contextual vc path error for {bad_path:?}, got:\n{}",
            stderr_str(&vc_out)
        );
    }

    // 4. Reject missing `repo/` when `checker` is present
    let missing_repo_dir = tmp.path().join("missing_repo");
    copy_dir_all(&ws.join("fixtures/task_01_sql_audit"), &missing_repo_dir);
    fs::remove_dir_all(missing_repo_dir.join("repo")).unwrap();
    let repo_out = run_tine_dev(&["fixture", "validate", missing_repo_dir.to_str().unwrap()]);
    assert_eq!(repo_out.status.code(), Some(1));
    assert!(
        stderr_str(&repo_out).contains("missing required repo directory"),
        "expected missing repo error, got:\n{}",
        stderr_str(&repo_out)
    );

    // 5. Reject broken symlink inside `repo/` on Unix
    #[cfg(unix)]
    {
        let symlink_dir = tmp.path().join("broken_symlink_fixture");
        copy_dir_all(&ws.join("fixtures/task_01_sql_audit"), &symlink_dir);
        std::os::unix::fs::symlink(
            tmp.path().join("nonexistent_target"),
            symlink_dir.join("repo/dangling.rs"),
        )
        .unwrap();
        let sym_out = run_tine_dev(&["fixture", "validate", symlink_dir.to_str().unwrap()]);
        assert_eq!(sym_out.status.code(), Some(1));
        assert!(
            stderr_str(&sym_out).contains("broken symlink"),
            "expected broken symlink error, got:\n{}",
            stderr_str(&sym_out)
        );
    }
}

#[test]
fn dev_cli_checker_multiple_and_invalid_repo_selects_local_profile() {
    let tmp = TestDir::new("checker_multi_and_local_profile");

    // 1. Unified `CheckerSpec` accepts `work_file_contains: { "out.txt": ["a", "b"] }` and denies unknown keys.
    let multi_dir = tmp.path().join("multi_checker_fixture");
    fs::create_dir_all(multi_dir.join("repo")).unwrap();
    fs::write(multi_dir.join("repo/in.txt"), "hello").unwrap();
    fs::write(
        multi_dir.join("fixture.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "id": "multi_checker_fixture",
            "category": "coordination",
            "allow_exec": false,
            "checker": {
                "stdout_contains": ["ok"],
                "work_files_exist": ["out.txt"],
                "work_file_contains": {
                    "out.txt": ["a", "b"]
                }
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        multi_dir.join("solution.rs"),
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> {\n    let _ = cx.repo.read_to_string(\"in.txt\").await?;\n    cx.work.write(\"out.txt\", \"a b\").await?;\n    println!(\"ok\");\n    Ok(())\n}\n",
    )
    .unwrap();

    let env = FixtureJsonEnvelope::from_dir(&multi_dir).unwrap();
    let parsed_checker: CheckerSpec = env.parse_checker().unwrap().unwrap();
    assert_eq!(
        parsed_checker.work_file_contains.get("out.txt"),
        Some(&CheckerContentSpec::Multiple(vec![
            "a".to_string(),
            "b".to_string()
        ]))
    );

    let multi_out = run_tine_dev(&[
        "fixture",
        "validate",
        multi_dir.to_str().unwrap(),
        "--check-source",
    ]);
    assert!(
        multi_out.status.success(),
        "fixture validate failed on multiple work_file_contains:\n{}",
        stderr_str(&multi_out)
    );

    let bad_env = FixtureJsonEnvelope::from_json_str(
        r#"{"id":"bad","checker":{"work_file_contains":{"out.txt":["a"]},"extra_key":1}}"#,
    )
    .unwrap();
    let bad_err = bad_env
        .parse_checker()
        .expect_err("unknown checker key should fail");
    assert!(
        bad_err.contains("unknown field"),
        "expected unknown field error, got: {bad_err}"
    );

    // 2. When `repo/` exists with invalid contents, `validate_fixture_dir` still selects
    //    `CapProfile::LOCAL` (rejecting `cx.vc`) instead of widening to `CapProfile::ALL`.
    let vc_in_local_src = r#"use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.vc.repo("app").at("main@tip").list(".").await?;
    Ok(())
}
"#;

    // 2a. Cross-platform: `repo` exists as a regular file (invalid repo)
    let file_repo_dir = tmp.path().join("invalid_repo_file");
    fs::create_dir_all(&file_repo_dir).unwrap();
    fs::write(
        file_repo_dir.join("fixture.json"),
        r#"{"id":"invalid_repo_file","category":"coordination","allow_exec":false}"#,
    )
    .unwrap();
    fs::write(file_repo_dir.join("solution.rs"), vc_in_local_src).unwrap();
    fs::write(file_repo_dir.join("repo"), "not a directory").unwrap();

    let report = validate_fixtures_path(&file_repo_dir, true).unwrap();
    assert!(!report.ok);
    assert_eq!(report.fixtures.len(), 1);
    let entry = &report.fixtures[0];
    assert!(!entry.has_repo);
    assert!(
        entry
            .errors
            .iter()
            .any(|e| e.contains("repo path is not a directory")),
        "expected invalid repo error, got: {:?}",
        entry.errors
    );
    assert!(
        entry
            .errors
            .iter()
            .any(|e| e.contains("tine_check failed") && e.contains("cx.vc")),
        "expected CapProfile::LOCAL rejection of `cx.vc`, got: {:?}",
        entry.errors
    );

    // 2b. Unix: `repo/` directory exists with invalid contents (broken symlink)
    #[cfg(unix)]
    {
        let broken_repo_dir = tmp.path().join("invalid_repo_dir");
        fs::create_dir_all(broken_repo_dir.join("repo")).unwrap();
        fs::write(
            broken_repo_dir.join("fixture.json"),
            r#"{"id":"invalid_repo_dir","category":"coordination","allow_exec":false}"#,
        )
        .unwrap();
        fs::write(broken_repo_dir.join("solution.rs"), vc_in_local_src).unwrap();
        std::os::unix::fs::symlink(
            tmp.path().join("missing_target"),
            broken_repo_dir.join("repo/dangling.rs"),
        )
        .unwrap();

        let cli_out = run_tine_dev(&[
            "fixture",
            "validate",
            broken_repo_dir.to_str().unwrap(),
            "--check-source",
            "--json",
        ]);
        assert_eq!(cli_out.status.code(), Some(1));
        let parsed: JsonValue = serde_json::from_str(&stdout_str(&cli_out)).unwrap();
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["fixtures"][0]["has_repo"], false);
        let errs: Vec<&str> = parsed["fixtures"][0]["errors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            errs.iter().any(|e| e.contains("broken symlink")),
            "expected broken symlink error, got: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("tine_check failed") && e.contains("cx.vc")),
            "expected CapProfile::LOCAL rejection of `cx.vc`, got: {errs:?}"
        );
    }
}
