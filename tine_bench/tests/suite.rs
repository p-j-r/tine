use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use tine_bench::{
    BenchReport, CheckerSpec, collect_work_files, discover_fixtures, estimate_tokens,
    load_fixture, render_markdown, run_suite, validate_checker,
};

fn workspace_fixtures_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("fixtures")
}

#[test]
fn token_estimator_and_checker_validation() {
    assert_eq!(estimate_tokens(""), 0);
    assert_eq!(estimate_tokens("   \n\t "), 0);
    assert_eq!(estimate_tokens("let x = 1;"), 5);
    assert!(estimate_tokens("pub async fn run(cx: Cx) -> Result<()>") > 8);

    let checker = CheckerSpec {
        stdout_contains: vec!["ok".to_string()],
        stdout_not_contains: vec!["panic".to_string()],
        work_files_exist: vec!["out/report.json".to_string()],
        work_file_contains: BTreeMap::from([(
            "out/report.json".to_string(),
            "\"ok\":true".to_string(),
        )]),
    };

    let mut work = BTreeMap::new();
    work.insert("out/report.json".to_string(), b"{\"ok\":true}\n".to_vec());
    let pass = validate_checker(&checker, "status=ok\n", &work);
    assert!(pass.passed, "expected pass, got {:?}", pass.failures);

    let fail = validate_checker(&checker, "panic\n", &BTreeMap::new());
    assert!(!fail.passed);
    assert_eq!(fail.failures.len(), 4);
}

#[test]
fn full_55_fixture_suite_parity_and_report() {
    let fixtures_dir = workspace_fixtures_dir();
    let discovered = discover_fixtures(&fixtures_dir).expect("discover fixtures");
    assert_eq!(discovered.len(), 55, "expected 55 fixtures");

    let report: BenchReport = run_suite(&fixtures_dir, true).expect("run_suite");
    assert_eq!(report.total_tasks, 55);

    let mut vm_failures = Vec::new();
    let mut rustc_failures = Vec::new();
    let mut stdout_mismatches = Vec::new();
    let mut work_vm_rustc_mismatches = Vec::new();

    for t in &report.tasks {
        if !t.tine_vm.pass {
            vm_failures.push(format!("{}: {:?}", t.id, t.tine_vm.error));
        }
        let rc = t.tine_rustc.as_ref().expect("rustc included");
        if !rc.pass {
            rustc_failures.push(format!("{}: {:?}", t.id, rc.error));
        }
        if t.stdout_parity_vm_vs_rustc != Some(true) {
            stdout_mismatches.push(format!(
                "{}: vm={:?} rustc={:?}",
                t.id, t.tine_vm.stdout, rc.stdout
            ));
        }
        if t.work_files_parity_vm_vs_rustc != Some(true) {
            work_vm_rustc_mismatches.push(t.id.clone());
        }
    }

    assert!(vm_failures.is_empty(), "Tine VM failures:\n{}", vm_failures.join("\n"));
    assert!(
        rustc_failures.is_empty(),
        "Tine rustc failures:\n{}",
        rustc_failures.join("\n")
    );
    assert!(
        stdout_mismatches.is_empty(),
        "Stdout parity mismatches:\n{}",
        stdout_mismatches.join("\n")
    );
    assert!(
        work_vm_rustc_mismatches.is_empty(),
        "VM vs rustc work_files mismatches: {:?}",
        work_vm_rustc_mismatches
    );

    // Check target summary and fuel profiles
    assert!(report.section7_target.meets_check_target_ge_85pct);
    assert!(report.section7_target.within_5pp_of_rustc);
    assert!(report.section7_target.overall_passed);
    let pure_profiles: Vec<_> = report
        .fuel_profiles
        .iter()
        .filter(|f| f.category == "pure_compute")
        .collect();
    assert_eq!(pure_profiles.len(), 6);
    assert!(
        pure_profiles
            .iter()
            .all(|f| f.total_fuel > 0 && f.max_single_call_fuel > 0 && f.top_fn.is_some()),
        "all 6 pure_compute fixtures should record helper fuel profiles"
    );

    // Check report JSON roundtrip and Markdown rendering
    let json = serde_json::to_string_pretty(&report).expect("serialize BenchReport");
    let roundtrip: BenchReport = serde_json::from_str(&json).expect("deserialize BenchReport");
    assert_eq!(roundtrip.total_tasks, 55);
    assert_eq!(roundtrip.runner_summaries.len(), 2);
    assert_eq!(roundtrip.category_summaries.len(), 5);
    assert_eq!(roundtrip.fuel_profiles.len(), 55);

    let md = render_markdown(&report);
    assert!(md.contains("55/55"));
    assert!(md.contains("pure_compute"));
    assert!(md.contains("task_01_sql_audit"));
    assert!(md.contains("task_50_log_clustering"));
    assert!(md.contains("task_55_async_join_ten_reads"));

    // Print Markdown report when running with --nocapture so metrics can be inspected.
    eprintln!("\n{md}\n");
    let _ = collect_work_files(tmp_noop_path());
}

#[test]
fn run_suite_skip_rustc_and_missing_dir_errors() {
    let tmp = TempDir::new().unwrap();
    let suite_dir = tmp.path().join("suite");
    let task_dir = suite_dir.join("task_01_smoke");
    fs::create_dir_all(task_dir.join("repo")).unwrap();
    fs::write(task_dir.join("repo/hello.txt"), "hello").unwrap();

    let fx_val = serde_json::json!({
        "id": "smoke_test",
        "category": "coordination",
        "prompt": "test",
        "clock_seed": 1_700_000_000_000u64,
        "rand_seed": 12345u64,
        "allow_exec": false,
        "checker": {
            "stdout_contains": ["hello"],
            "stdout_not_contains": ["error"],
            "work_files_exist": ["out.txt"],
            "work_file_contains": {"out.txt": "hello"}
        }
    });
    fs::write(
        task_dir.join("fixture.json"),
        serde_json::to_string_pretty(&fx_val).unwrap(),
    )
    .unwrap();
    fs::write(
        task_dir.join("solution.rs"),
        r#"use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let msg = cx.repo.read_to_string("hello.txt").await?;
    cx.work.write("out.txt", &msg).await?;
    println!("{msg}");
    Ok(())
}
"#,
    )
    .unwrap();

    let loaded = load_fixture(&task_dir).unwrap();
    assert_eq!(loaded.id, "smoke_test");

    let report = run_suite(&suite_dir, false).expect("run_suite without rustc");
    assert!(!report.include_rustc);
    assert_eq!(report.runner_summaries.len(), 1);
    assert_eq!(report.tasks.len(), 1);
    assert!(report.tasks[0].tine_vm.pass);
    assert!(report.tasks[0].tine_rustc.is_none());
    assert!(report.section7_target.overall_passed);

    // Missing fixtures dir error
    assert!(run_suite(&tmp.path().join("does_not_exist"), false).is_err());
}

fn tmp_noop_path() -> &'static Path {
    Path::new("/nonexistent_tine_bench_noop_check")
}
