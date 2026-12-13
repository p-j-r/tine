use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use tempfile::TempDir;
use tine_bench::{
    BenchReport, CheckerSpec, assemble_js_script, collect_work_files, discover_fixtures,
    estimate_tokens, load_fixture, render_markdown, run_suite, validate_checker,
};
use tine_std::host::{AgentReplyRule, ExecReplyRule, HostBackend, HostRequest, JudgeReplyRule, SimFixture, SimHost};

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
        work_file_contains: BTreeMap::from([("out/report.json".to_string(), "\"ok\":true".to_string())]),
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
fn js_helpers_match_tine_std_deterministically() {
    let cases = ["", "a", "abc", &"x".repeat(64), &"y".repeat(65), &"z".repeat(1024), &"w".repeat(1025), &"q".repeat(2048), &"m".repeat(3500)];
    let expected_hashes: Vec<(String, String)> = cases
        .iter()
        .map(|s| {
            (
                tine_std::hash::sha256_str(s),
                tine_std::hash::blake3_str(s),
            )
        })
        .collect();

    let old_txt = "alpha\nbeta\ngamma\ndelta\n";
    let new_txt = "alpha\nbeta_2\ngamma\nepsilon\n";
    let expected_diff_lines: Vec<(&'static str, String)> = tine_std::diff::diff_lines(old_txt, new_txt)
        .into_iter()
        .map(|d| {
            let tag = match d.tag {
                tine_std::diff::DiffTag::Equal => "Equal",
                tine_std::diff::DiffTag::Delete => "Delete",
                tine_std::diff::DiffTag::Insert => "Insert",
            };
            (tag, d.value)
        })
        .collect();
    let expected_udiff = tine_std::diff::unified_diff(old_txt, new_txt, "a.txt", "b.txt");
    let expected_patched = tine_std::diff::apply_patch(old_txt, &expected_udiff).expect("apply_patch");
    assert_eq!(expected_patched, new_txt);

    let csv_in = "name,note\n\"alice, bob\",\"quoted \"\"hi\"\"\"\ncharlie,plain\n";
    let expected_csv_rows = tine_std::csv::parse(csv_in).expect("csv parse");
    let expected_csv_out = tine_std::csv::to_csv(&expected_csv_rows).expect("csv encode");

    let js_test_body = format!(
        r#"
async function run(cx) {{
  const cases = {cases_json};
  const hashes = cases.map((s) => [TineHash.sha256_str(s), TineHash.blake3_str(s)]);
  const dl = TineDiff.diff_lines({old_json}, {new_json});
  const udiff = TineDiff.unified_diff({old_json}, {new_json}, "a.txt", "b.txt");
  const patched = TineDiff.apply_patch({old_json}, udiff);
  const csvRows = TineCsv.parse({csv_json});
  const csvOut = TineCsv.to_csv(csvRows);
  const rx = TineRegex.new("[,;]");
  const splitOut = rx.split("a,b;c");
  const splitCap = TineRegex.new("(,|;)").split("a,b;c");
  const pathChecks = {{
    norm: TinePath.normalize("./src/../src/main.rs"),
    join: TinePath.join("src", "lib.rs"),
    parent: TinePath.parent("src/lib.rs"),
    name: TinePath.file_name("src/lib.rs"),
    ext: TinePath.extension("src/lib.rs"),
    stem: TinePath.file_stem("src/lib.rs"),
    g1: TinePath.glob_match("src/**/*.rs", "src/auth.rs"),
    g2: TinePath.glob_match("src/**/*.rs", "src/a/b/auth.rs"),
    g3: TinePath.glob_match("src/**/*.rs", "tests/auth.rs"),
  }};
  await cx.work.write("out.json", JSON.stringify({{
    hashes, dl, udiff, patched, csvRows, csvOut, splitOut, splitCap, pathChecks
  }}));
}}
"#,
        cases_json = serde_json::to_string(&cases).unwrap(),
        old_json = serde_json::to_string(&old_txt).unwrap(),
        new_json = serde_json::to_string(&new_txt).unwrap(),
        csv_json = serde_json::to_string(&csv_in).unwrap(),
    );

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let work = tmp.path().join("work");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&work).unwrap();

    let cfg_path = tmp.path().join("cfg.json");
    let script_path = tmp.path().join("test.cjs");
    let cfg = serde_json::json!({
        "repoDir": fs::canonicalize(&repo).unwrap(),
        "workDir": fs::canonicalize(&work).unwrap(),
        "fixture": SimFixture::default(),
    });
    fs::write(&cfg_path, serde_json::to_string(&cfg).unwrap()).unwrap();
    fs::write(&script_path, assemble_js_script(&js_test_body).unwrap()).unwrap();

    let node = env::var_os("NODE").unwrap_or_else(|| "node".into());
    let out = Command::new(node)
        .arg(&script_path)
        .env("TINE_JS_CONFIG", &cfg_path)
        .output()
        .expect("run node");
    assert!(
        out.status.success(),
        "node helper test failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let got: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(work.join("out.json")).unwrap()).unwrap();

    for (i, (sha, b3)) in expected_hashes.iter().enumerate() {
        assert_eq!(got["hashes"][i][0].as_str().unwrap(), sha, "sha256 case {i}");
        assert_eq!(got["hashes"][i][1].as_str().unwrap(), b3, "blake3 case {i}");
    }

    let got_dl = got["dl"].as_array().unwrap();
    assert_eq!(got_dl.len(), expected_diff_lines.len());
    for (i, (tag, val)) in expected_diff_lines.iter().enumerate() {
        assert_eq!(got_dl[i]["tag"].as_str().unwrap(), *tag);
        assert_eq!(got_dl[i]["value"].as_str().unwrap(), val);
    }

    assert_eq!(got["udiff"].as_str().unwrap(), expected_udiff);
    assert_eq!(got["patched"].as_str().unwrap(), expected_patched);
    assert_eq!(
        serde_json::from_value::<Vec<Vec<String>>>(got["csvRows"].clone()).unwrap(),
        expected_csv_rows
    );
    assert_eq!(got["csvOut"].as_str().unwrap(), expected_csv_out);
    assert_eq!(
        serde_json::from_value::<Vec<String>>(got["splitOut"].clone()).unwrap(),
        vec!["a", "b", "c"]
    );
    assert_eq!(
        serde_json::from_value::<Vec<String>>(got["splitCap"].clone()).unwrap(),
        vec!["a", "b", "c"]
    );
    assert_eq!(got["pathChecks"]["norm"], "src/main.rs");
    assert_eq!(got["pathChecks"]["join"], "src/lib.rs");
    assert_eq!(got["pathChecks"]["parent"], "src");
    assert_eq!(got["pathChecks"]["name"], "lib.rs");
    assert_eq!(got["pathChecks"]["ext"], "rs");
    assert_eq!(got["pathChecks"]["stem"], "lib");
    assert_eq!(got["pathChecks"]["g1"], true);
    assert_eq!(got["pathChecks"]["g2"], true);
    assert_eq!(got["pathChecks"]["g3"], false);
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
    let mut js_failures = Vec::new();
    let mut bash_failures = Vec::new();
    let mut stdout_mismatches = Vec::new();
    let mut work_vm_rustc_mismatches = Vec::new();
    let mut work_vm_js_mismatches = Vec::new();
    let mut work_vm_bash_mismatches = Vec::new();

    for t in &report.tasks {
        if !t.tine_vm.pass {
            vm_failures.push(format!("{}: {:?}", t.id, t.tine_vm.error));
        }
        let rc = t.tine_rustc.as_ref().expect("rustc included");
        if !rc.pass {
            rustc_failures.push(format!("{}: {:?}", t.id, rc.error));
        }
        if !t.js_node.pass {
            js_failures.push(format!("{}: {:?}", t.id, t.js_node.error));
        }
        if !t.bash_eh.pass {
            bash_failures.push(format!("{}: {:?}", t.id, t.bash_eh.error));
        }
        if !t.stdout_parity_all_runners {
            stdout_mismatches.push(format!(
                "{}: vm={:?} rustc={:?} js={:?} bash={:?}",
                t.id, t.tine_vm.stdout, rc.stdout, t.js_node.stdout, t.bash_eh.stdout
            ));
        }
        if t.work_files_parity_vm_vs_rustc != Some(true) {
            work_vm_rustc_mismatches.push(t.id.clone());
        }
        if !t.work_files_parity_vm_vs_js {
            work_vm_js_mismatches.push(t.id.clone());
        }
        if !t.work_files_parity_vm_vs_bash {
            work_vm_bash_mismatches.push(t.id.clone());
        }
    }

    assert!(vm_failures.is_empty(), "Tine VM failures:\n{}", vm_failures.join("\n"));
    assert!(rustc_failures.is_empty(), "Tine rustc failures:\n{}", rustc_failures.join("\n"));
    assert!(js_failures.is_empty(), "JS baseline failures:\n{}", js_failures.join("\n"));
    assert!(bash_failures.is_empty(), "Bash baseline failures:\n{}", bash_failures.join("\n"));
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
    assert!(
        work_vm_js_mismatches.is_empty(),
        "VM vs JS work_files mismatches: {:?}",
        work_vm_js_mismatches
    );
    assert!(
        work_vm_bash_mismatches.is_empty(),
        "VM vs Bash work_files mismatches: {:?}",
        work_vm_bash_mismatches
    );

    // Check §7 target summary and fuel profiles
    assert!(report.section7_target.meets_check_target_ge_85pct);
    assert!(report.section7_target.within_5pp_of_best_baseline);
    assert!(report.section7_target.overall_passed);
    let pure_profiles: Vec<_> = report
        .fuel_profiles
        .iter()
        .filter(|f| f.category == "pure_compute")
        .collect();
    assert_eq!(pure_profiles.len(), 6);
    assert!(
        pure_profiles.iter().all(|f| f.crosses_50pct_share_threshold),
        "all 6 pure_compute fixtures should cross 50% pure fuel share"
    );

    // Check report JSON roundtrip and Markdown rendering
    let json = serde_json::to_string_pretty(&report).expect("serialize BenchReport");
    let roundtrip: BenchReport = serde_json::from_str(&json).expect("deserialize BenchReport");
    assert_eq!(roundtrip.total_tasks, 55);
    assert_eq!(roundtrip.runner_summaries.len(), 4);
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
fn bash_eh_stub_supports_all_subcommands_and_matches_simhost_rng() {
    let fixture = SimFixture {
        id: "eh_subcommand_test".to_string(),
        category: "coordination".to_string(),
        prompt: "test".to_string(),
        clock_seed: 1_700_000_000_000,
        rand_seed: 12345,
        allow_exec: true,
        transcript_initial: "{\"v\":1}".to_string(),
        transcript_accept_propose: true,
        agents: vec![
            AgentReplyRule {
                prompt_contains: "alpha".to_string(),
                found: true,
                summary: "found alpha".to_string(),
                text: "alpha details".to_string(),
                status: "ok".to_string(),
                ok: true,
                data: tine_std::json::Value::from_serde_json(serde_json::json!({"k": 1})),
            },
            AgentReplyRule {
                prompt_contains: "beta".to_string(),
                found: false,
                summary: "beta clean".to_string(),
                text: "beta details".to_string(),
                status: "ok".to_string(),
                ok: true,
                data: tine_std::json::Value::Null,
            },
        ],
        judge: vec![JudgeReplyRule {
            state_contains: "ready".to_string(),
            question_contains: "ship".to_string(),
            answer: true,
            reason: "green".to_string(),
        }],
        exec: vec![ExecReplyRule {
            cmd_contains: "echo".to_string(),
            exit_code: 0,
            stdout: "hi\n".to_string(),
            stderr: String::new(),
        }],
        vc: Default::default(),
    };

    // Query SimHost directly for expected u64 + range + clock values
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let sim = SimHost::new(&repo, fixture.clone()).unwrap();
    let expected_u64 = sim
        .call(HostRequest {
            capability: "rand".to_string(),
            method: "u64".to_string(),
            args: tine_std::json::Value::from_serde_json(serde_json::json!({})),
        })
        .unwrap();
    let expected_range = sim
        .call(HostRequest {
            capability: "rand".to_string(),
            method: "range".to_string(),
            args: tine_std::json::Value::from_serde_json(serde_json::json!({"low": "10", "high": "20"})),
        })
        .unwrap();

    // Build a temporary single-task fixture directory exercising all 12 `eh` CLI subcommands
    let suite_dir = tmp.path().join("suite");
    let task_dir = suite_dir.join("task_01_eh_cli");
    fs::create_dir_all(task_dir.join("repo")).unwrap();

    let fx_val = serde_json::json!({
        "id": fixture.id,
        "category": fixture.category,
        "prompt": fixture.prompt,
        "clock_seed": fixture.clock_seed,
        "rand_seed": fixture.rand_seed,
        "allow_exec": true,
        "transcript_initial": "{\"v\":1}",
        "transcript_accept_propose": true,
        "agents": [
            {"prompt_contains": "alpha", "found": true, "summary": "found alpha", "text": "alpha details", "status": "ok", "ok": true, "data": {"k": 1}},
            {"prompt_contains": "beta", "found": false, "summary": "beta clean", "text": "beta details", "status": "ok", "ok": true, "data": null}
        ],
        "judge": [
            {"state_contains": "ready", "question_contains": "ship", "answer": true, "reason": "green"}
        ],
        "exec": [
            {"cmd_contains": "echo", "exit_code": 0, "stdout": "hi\n", "stderr": ""}
        ],
        "checker": {
            "stdout_contains": ["ok=true"],
            "stdout_not_contains": ["error"],
            "work_files_exist": ["eh_out.txt"],
            "work_file_contains": {"eh_out.txt": "accepted=true"}
        }
    });
    fs::write(task_dir.join("fixture.json"), serde_json::to_string_pretty(&fx_val).unwrap()).unwrap();
    fs::write(
        task_dir.join("solution.rs"),
        r#"use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    cx.work.write("eh_out.txt", "accepted=true\n").await?;
    println!("ok=true");
    Ok(())
}
"#,
    )
    .unwrap();
    fs::write(
        task_dir.join("baseline.js"),
        r#"async function run(cx) {
  await cx.work.write("eh_out.txt", "accepted=true\n");
  console.log("ok=true");
}
"#,
    )
    .unwrap();
    let expected_u64_str = expected_u64.as_str().unwrap().to_string();
    let expected_range_str = expected_range.as_str().unwrap().to_string();
    let bash_script = format!(
        r#"#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${{EH_CLI:-eh}}"
a1="$("$EH_CLI" agents spawn --prompt "scan alpha" --budget 100 --grant "repo:ro" --profile "sec")"
a2="$("$EH_CLI" agents spawn --prompt "scan beta" --budget 100)"
"$EH_CLI" agents send --id "$a1" --message "focus"
w1="$("$EH_CLI" agents wait --id "$a1")"
jany="$("$EH_CLI" agents join_any "$a1" "$a2")"
jall="$("$EH_CLI" agents join_all "$a1" "$a2")"
jdg="$("$EH_CLI" judge ask --state "ready" --question "can ship?")"
ex="$("$EH_CLI" exec run --cmd "echo hi" --timeout 5)"
tx0="$("$EH_CLI" transcript read)"
acc="$("$EH_CLI" transcript propose --json '{{"v":2}}')"
c0="$("$EH_CLI" clock now)"
c1="$("$EH_CLI" clock now)"
ru="$("$EH_CLI" rand u64)"
rr="$("$EH_CLI" rand range --low 10 --high 20)"
[ "$ru" = "{expected_u64_str}" ]
[ "$rr" = "{expected_range_str}" ]
[ "$c0" = "1700000000000" ]
[ "$c1" = "1700000000001" ]
[ "$tx0" = '{{"v":1}}' ]
[ "$acc" = "true" ]
[ "$(printf '%s' "$w1" | jq -r '.summary')" = "found alpha" ]
[ "$(printf '%s' "$jany" | jq -r '.remaining[0]')" = "$a2" ]
[ "$(printf '%s' "$jall" | jq -r '.[1].report.summary')" = "beta clean" ]
[ "$(printf '%s' "$jdg" | jq -r '.verdicts[0].answer')" = "true" ]
[ "$(printf '%s' "$ex" | jq -r '.exit_code')" = "0" ]
printf 'accepted=%s\n' "$acc" > "$EH_WORK_DIR/eh_out.txt"
printf 'ok=true\n'
"#
    );
    fs::write(task_dir.join("baseline.sh"), bash_script).unwrap();

    let loaded = load_fixture(&task_dir).unwrap();
    assert_eq!(loaded.id, "eh_subcommand_test");

    let report = run_suite(&suite_dir, false).expect("run_suite without rustc");
    assert!(!report.include_rustc);
    assert_eq!(report.runner_summaries.len(), 3);
    assert_eq!(report.tasks.len(), 1);
    assert!(report.tasks[0].tine_vm.pass);
    assert!(report.tasks[0].js_node.pass);
    assert!(report.tasks[0].bash_eh.pass, "bash err: {:?}", report.tasks[0].bash_eh.error);
    assert!(report.tasks[0].tine_rustc.is_none());

    // Also verify missing fixtures dir error
    assert!(run_suite(&tmp.path().join("does_not_exist"), false).is_err());
}

fn tmp_noop_path() -> &'static Path {
    Path::new("/nonexistent_tine_bench_noop_check")
}
