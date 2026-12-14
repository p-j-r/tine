use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tine_oracle::prebuilt_tine_std;

use crate::error::BenchError;
use crate::fixture::{TaskCodeMetrics, discover_fixtures, load_fixture};
use crate::runners::{RustcRunnerOutput, VmRunnerOutput, run_tine_rustc, run_tine_vm};

/// Identifier for one of the two Tine benchmark runners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunnerKind {
    TineVm,
    TineRustc,
}

/// Aggregated metrics for a single runner across the suite.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerSummary {
    pub runner: RunnerKind,
    pub runner_name: String,
    pub total: usize,
    pub passed: usize,
    pub pass_rate_pct: f64,
    pub first_try_check_passed: Option<usize>,
    pub first_try_check_rate_pct: Option<f64>,
    pub mean_check_us: Option<f64>,
    pub p95_check_us: Option<u64>,
    pub mean_compile_us: Option<f64>,
    pub mean_run_us: f64,
    pub p95_run_us: u64,
    pub total_code_bytes: usize,
    pub mean_code_bytes: f64,
    pub total_tokens: usize,
    pub mean_tokens: f64,
}

/// Target evaluation comparing Tine VM against `rustc` + `SimHost`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section7TargetCheck {
    pub tine_first_try_check_pct: f64,
    pub meets_check_target_ge_85pct: bool,
    pub tine_vm_pass_rate_pct: f64,
    pub tine_rustc_pass_rate_pct: Option<f64>,
    pub pass_rate_gap_pp: Option<f64>,
    pub within_5pp_of_rustc: bool,
    pub stdout_parity_pct: Option<f64>,
    pub work_files_parity_pct: Option<f64>,
    pub overall_passed: bool,
}

/// Per-category breakdown across the five fixture categories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategorySummary {
    pub category: String,
    pub task_count: usize,
    pub vm_passed: usize,
    pub rustc_passed: Option<usize>,
    pub mean_vm_check_us: f64,
    pub mean_vm_run_us: f64,
    pub mean_vm_fuel: f64,
    pub mean_tine_tokens: f64,
}

/// Per-task VM fuel & memory profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskFuelProfile {
    pub task_id: String,
    pub category: String,
    pub total_fuel: u64,
    pub max_single_call_fuel: u64,
    pub top_fn: Option<String>,
    pub peak_memory_bytes: u64,
}

/// Complete per-task benchmark result across enabled runners.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskBenchResult {
    pub id: String,
    pub category: String,
    pub code_metrics: TaskCodeMetrics,
    pub tine_vm: VmRunnerOutput,
    pub tine_rustc: Option<RustcRunnerOutput>,
    pub stdout_parity_vm_vs_rustc: Option<bool>,
    pub work_files_parity_vm_vs_rustc: Option<bool>,
}

/// Complete benchmark report across all discovered task fixtures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub fixtures_dir: String,
    pub total_tasks: usize,
    pub include_rustc: bool,
    pub runner_summaries: Vec<RunnerSummary>,
    pub section7_target: Section7TargetCheck,
    pub category_summaries: Vec<CategorySummary>,
    pub fuel_profiles: Vec<TaskFuelProfile>,
    pub tasks: Vec<TaskBenchResult>,
}

/// Runs the full benchmark suite across every fixture in `fixtures_dir`.
pub fn run_suite(fixtures_dir: &Path, include_rustc: bool) -> Result<BenchReport, BenchError> {
    let task_dirs = discover_fixtures(fixtures_dir)?;
    if task_dirs.is_empty() {
        return Err(BenchError::Fixture(format!(
            "no task fixtures found in {}",
            fixtures_dir.display()
        )));
    }

    if include_rustc {
        prebuilt_tine_std()
            .map_err(|e| BenchError::Oracle(format!("prebuilt_tine_std failed: {e}")))?;
    }

    let mut tasks = Vec::with_capacity(task_dirs.len());
    for dir in &task_dirs {
        let fixture = load_fixture(dir)?;
        let tine_vm = run_tine_vm(&fixture)?;
        let tine_rustc = if include_rustc {
            Some(run_tine_rustc(&fixture)?)
        } else {
            None
        };

        let stdout_parity_vm_vs_rustc = tine_rustc
            .as_ref()
            .map(|rc| rc.stdout.as_bytes() == tine_vm.stdout.as_bytes());
        let work_files_parity_vm_vs_rustc = tine_rustc
            .as_ref()
            .map(|rc| rc.work_files == tine_vm.work_files);

        tasks.push(TaskBenchResult {
            id: fixture.id,
            category: fixture.category,
            code_metrics: fixture.code_metrics,
            tine_vm,
            tine_rustc,
            stdout_parity_vm_vs_rustc,
            work_files_parity_vm_vs_rustc,
        });
    }

    let runner_summaries = build_runner_summaries(&tasks, include_rustc);
    let section7_target = build_section7_target(&tasks, &runner_summaries);
    let category_summaries = build_category_summaries(&tasks, include_rustc);
    let fuel_profiles = build_fuel_profiles(&tasks);

    Ok(BenchReport {
        fixtures_dir: fixtures_dir.display().to_string(),
        total_tasks: tasks.len(),
        include_rustc,
        runner_summaries,
        section7_target,
        category_summaries,
        fuel_profiles,
        tasks,
    })
}

fn build_runner_summaries(tasks: &[TaskBenchResult], include_rustc: bool) -> Vec<RunnerSummary> {
    let total = tasks.len();
    let total_tine_bytes: usize = tasks.iter().map(|t| t.code_metrics.tine_bytes).sum();
    let total_tine_tokens: usize = tasks.iter().map(|t| t.code_metrics.tine_tokens).sum();

    let mut summaries = Vec::new();

    // 1. Tine VM
    let vm_passed = tasks.iter().filter(|t| t.tine_vm.pass).count();
    let vm_check_passed = tasks.iter().filter(|t| t.tine_vm.check_passed).count();
    let vm_checks: Vec<u64> = tasks.iter().map(|t| t.tine_vm.check_us).collect();
    let vm_compiles: Vec<u64> = tasks.iter().map(|t| t.tine_vm.compile_us).collect();
    let vm_runs: Vec<u64> = tasks.iter().map(|t| t.tine_vm.run_us).collect();
    summaries.push(RunnerSummary {
        runner: RunnerKind::TineVm,
        runner_name: "Tine VM".to_string(),
        total,
        passed: vm_passed,
        pass_rate_pct: pct(vm_passed, total),
        first_try_check_passed: Some(vm_check_passed),
        first_try_check_rate_pct: Some(pct(vm_check_passed, total)),
        mean_check_us: Some(mean_u64(&vm_checks)),
        p95_check_us: Some(p95_u64(&vm_checks)),
        mean_compile_us: Some(mean_u64(&vm_compiles)),
        mean_run_us: mean_u64(&vm_runs),
        p95_run_us: p95_u64(&vm_runs),
        total_code_bytes: total_tine_bytes,
        mean_code_bytes: mean_usize(total_tine_bytes, total),
        total_tokens: total_tine_tokens,
        mean_tokens: mean_usize(total_tine_tokens, total),
    });

    // 2. Tine rustc + SimHost
    if include_rustc {
        let rc_results: Vec<&RustcRunnerOutput> =
            tasks.iter().filter_map(|t| t.tine_rustc.as_ref()).collect();
        let rc_total = rc_results.len();
        let rc_passed = rc_results.iter().filter(|r| r.pass).count();
        let rc_compiles: Vec<u64> = rc_results.iter().map(|r| r.compile_us).collect();
        let rc_runs: Vec<u64> = rc_results.iter().map(|r| r.run_us).collect();
        summaries.push(RunnerSummary {
            runner: RunnerKind::TineRustc,
            runner_name: "Tine rustc".to_string(),
            total: rc_total,
            passed: rc_passed,
            pass_rate_pct: pct(rc_passed, rc_total),
            first_try_check_passed: None,
            first_try_check_rate_pct: None,
            mean_check_us: None,
            p95_check_us: None,
            mean_compile_us: Some(mean_u64(&rc_compiles)),
            mean_run_us: mean_u64(&rc_runs),
            p95_run_us: p95_u64(&rc_runs),
            total_code_bytes: total_tine_bytes,
            mean_code_bytes: mean_usize(total_tine_bytes, rc_total),
            total_tokens: total_tine_tokens,
            mean_tokens: mean_usize(total_tine_tokens, rc_total),
        });
    }

    summaries
}

fn build_section7_target(
    tasks: &[TaskBenchResult],
    summaries: &[RunnerSummary],
) -> Section7TargetCheck {
    let vm = summaries
        .iter()
        .find(|s| s.runner == RunnerKind::TineVm)
        .expect("TineVm summary always present");
    let rustc = summaries.iter().find(|s| s.runner == RunnerKind::TineRustc);

    let check_pct = vm.first_try_check_rate_pct.unwrap_or(0.0);
    let meets_check = check_pct >= 85.0;
    let (rustc_rate, gap_pp, within_5pp, stdout_parity_pct, work_files_parity_pct, rustc_ok) =
        if let Some(rc) = rustc {
            let total = tasks.len();
            let stdout_matches = tasks
                .iter()
                .filter(|t| t.stdout_parity_vm_vs_rustc == Some(true))
                .count();
            let work_matches = tasks
                .iter()
                .filter(|t| t.work_files_parity_vm_vs_rustc == Some(true))
                .count();
            let gap = rc.pass_rate_pct - vm.pass_rate_pct;
            let within = gap <= 5.0;
            let sp = pct(stdout_matches, total);
            let wp = pct(work_matches, total);
            let ok = rc.passed == rc.total && stdout_matches == total && work_matches == total;
            (
                Some(rc.pass_rate_pct),
                Some(gap),
                within,
                Some(sp),
                Some(wp),
                ok,
            )
        } else {
            (None, None, true, None, None, true)
        };

    Section7TargetCheck {
        tine_first_try_check_pct: check_pct,
        meets_check_target_ge_85pct: meets_check,
        tine_vm_pass_rate_pct: vm.pass_rate_pct,
        tine_rustc_pass_rate_pct: rustc_rate,
        pass_rate_gap_pp: gap_pp,
        within_5pp_of_rustc: within_5pp,
        stdout_parity_pct,
        work_files_parity_pct,
        overall_passed: meets_check && within_5pp && vm.passed == vm.total && rustc_ok,
    }
}

fn build_category_summaries(
    tasks: &[TaskBenchResult],
    include_rustc: bool,
) -> Vec<CategorySummary> {
    let mut grouped: BTreeMap<String, Vec<&TaskBenchResult>> = BTreeMap::new();
    for t in tasks {
        grouped.entry(t.category.clone()).or_default().push(t);
    }

    let ordered_names = [
        "fanout_audit",
        "triage",
        "collect_summarize",
        "coordination",
        "pure_compute",
    ];
    let mut ordered_keys: Vec<String> = Vec::new();
    for name in ordered_names {
        if grouped.contains_key(name) {
            ordered_keys.push(name.to_string());
        }
    }
    for key in grouped.keys() {
        if !ordered_keys.contains(key) {
            ordered_keys.push(key.clone());
        }
    }

    let mut out = Vec::with_capacity(ordered_keys.len());
    for cat in ordered_keys {
        let items = &grouped[&cat];
        let count = items.len();
        let vm_passed = items.iter().filter(|t| t.tine_vm.pass).count();
        let rustc_passed = if include_rustc {
            Some(
                items
                    .iter()
                    .filter(|t| t.tine_rustc.as_ref().is_some_and(|r| r.pass))
                    .count(),
            )
        } else {
            None
        };
        let checks: Vec<u64> = items.iter().map(|t| t.tine_vm.check_us).collect();
        let runs: Vec<u64> = items.iter().map(|t| t.tine_vm.run_us).collect();
        let fuels: Vec<u64> = items.iter().map(|t| t.tine_vm.fuel_used).collect();
        let tine_tok: usize = items.iter().map(|t| t.code_metrics.tine_tokens).sum();

        out.push(CategorySummary {
            category: cat,
            task_count: count,
            vm_passed,
            rustc_passed,
            mean_vm_check_us: mean_u64(&checks),
            mean_vm_run_us: mean_u64(&runs),
            mean_vm_fuel: mean_u64(&fuels),
            mean_tine_tokens: mean_usize(tine_tok, count),
        });
    }
    out
}

fn build_fuel_profiles(tasks: &[TaskBenchResult]) -> Vec<TaskFuelProfile> {
    tasks
        .iter()
        .map(|t| TaskFuelProfile {
            task_id: t.id.clone(),
            category: t.category.clone(),
            total_fuel: t.tine_vm.fuel_used,
            max_single_call_fuel: t.tine_vm.max_single_call_fuel,
            top_fn: t.tine_vm.top_fn.clone(),
            peak_memory_bytes: t.tine_vm.peak_memory_bytes,
        })
        .collect()
}

/// Renders a complete human-readable Markdown report covering runner summaries, target checks,
/// category breakdowns, VM fuel profiles, and per-task rows.
pub fn render_markdown(report: &BenchReport) -> String {
    let mut out = String::with_capacity(8192);

    let _ = writeln!(out, "# Tine Benchmark & Parity Report");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- Fixtures directory: `{}` ({} tasks)",
        report.fixtures_dir, report.total_tasks
    );
    let _ = writeln!(out, "- `rustc` + `SimHost` included: `{}`", report.include_rustc);
    let _ = writeln!(out);

    let s7 = &report.section7_target;
    let _ = writeln!(out, "## Target Check");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- First-try `tine_check` success: **{:.1}%** (target `>= 85.0%`: **{}**)",
        s7.tine_first_try_check_pct,
        if s7.meets_check_target_ge_85pct {
            "PASS"
        } else {
            "FAIL"
        }
    );
    if let (Some(rc_rate), Some(gap), Some(sp), Some(wp)) = (
        s7.tine_rustc_pass_rate_pct,
        s7.pass_rate_gap_pp,
        s7.stdout_parity_pct,
        s7.work_files_parity_pct,
    ) {
        let _ = writeln!(
            out,
            "- Tine VM pass rate: **{:.1}%** vs `rustc` (**{:.1}%**, gap `{:+.1}pp`, target `<= 5.0pp`: **{}**)",
            s7.tine_vm_pass_rate_pct,
            rc_rate,
            gap,
            if s7.within_5pp_of_rustc { "PASS" } else { "FAIL" }
        );
        let _ = writeln!(
            out,
            "- VM vs `rustc` bit-exact parity: stdout **{:.1}%**, `work/` **{:.1}%**",
            sp, wp
        );
    } else {
        let _ = writeln!(out, "- Tine VM pass rate: **{:.1}%**", s7.tine_vm_pass_rate_pct);
    }
    let _ = writeln!(
        out,
        "- Overall target status: **{}**",
        if s7.overall_passed { "PASS" } else { "FAIL" }
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Runner Summary");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Runner | Pass | Pass % | Check Mean (us) | Check p95 (us) | Compile Mean (us) | Run Mean (us) | Run p95 (us) | Mean Bytes | Mean Tokens |"
    );
    let _ = writeln!(
        out,
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|"
    );
    for r in &report.runner_summaries {
        let check_mean = r
            .mean_check_us
            .map_or_else(|| "-".to_string(), |v| format!("{v:.1}"));
        let check_p95 = r
            .p95_check_us
            .map_or_else(|| "-".to_string(), |v| v.to_string());
        let comp_mean = r
            .mean_compile_us
            .map_or_else(|| "-".to_string(), |v| format!("{v:.1}"));
        let _ = writeln!(
            out,
            "| {} | {}/{} | {:.1}% | {} | {} | {} | {:.1} | {} | {:.1} | {:.1} |",
            r.runner_name,
            r.passed,
            r.total,
            r.pass_rate_pct,
            check_mean,
            check_p95,
            comp_mean,
            r.mean_run_us,
            r.p95_run_us,
            r.mean_code_bytes,
            r.mean_tokens,
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Per-Category Breakdown");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Category | Tasks | VM | Rustc | VM Check Mean (us) | VM Run Mean (us) | Mean Fuel | Mean Tokens |"
    );
    let _ = writeln!(
        out,
        "|---|---:|---:|---:|---:|---:|---:|---:|"
    );
    for c in &report.category_summaries {
        let rc_str = c
            .rustc_passed
            .map_or_else(|| "-".to_string(), |n| format!("{n}/{}", c.task_count));
        let _ = writeln!(
            out,
            "| {} | {} | {}/{} | {} | {:.1} | {:.1} | {:.0} | {:.1} |",
            c.category,
            c.task_count,
            c.vm_passed,
            c.task_count,
            rc_str,
            c.mean_vm_check_us,
            c.mean_vm_run_us,
            c.mean_vm_fuel,
            c.mean_tine_tokens,
        );
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## VM Fuel Profile — `pure_compute` (Tasks 45–50)");
    let _ = writeln!(out);
    write_fuel_table(
        &mut out,
        report
            .fuel_profiles
            .iter()
            .filter(|f| f.category == "pure_compute"),
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## VM Fuel Profile — All Tasks");
    let _ = writeln!(out);
    write_fuel_table(&mut out, report.fuel_profiles.iter());
    let _ = writeln!(out);

    let _ = writeln!(out, "## Per-Task Detail");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "| Task | Category | VM | Check (us) | VM Run (us) | Fuel | Rustc | Compile (us) | Rustc Run (us) | Tokens | Parity |"
    );
    let _ = writeln!(
        out,
        "|---|---|---|---:|---:|---:|---|---:|---:|---:|---:|"
    );
    for t in &report.tasks {
        let rc_pass = t
            .tine_rustc
            .as_ref()
            .map_or("-".to_string(), |r| pass_str(r.pass).to_string());
        let rc_comp = t
            .tine_rustc
            .as_ref()
            .map_or("-".to_string(), |r| r.compile_us.to_string());
        let rc_run = t
            .tine_rustc
            .as_ref()
            .map_or("-".to_string(), |r| r.run_us.to_string());
        let parity = match (t.stdout_parity_vm_vs_rustc, t.work_files_parity_vm_vs_rustc) {
            (Some(true), Some(true)) => "MATCH",
            (Some(_), Some(_)) => "DIFF",
            _ => "-",
        };
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            t.id,
            t.category,
            pass_str(t.tine_vm.pass),
            t.tine_vm.check_us,
            t.tine_vm.run_us,
            t.tine_vm.fuel_used,
            rc_pass,
            rc_comp,
            rc_run,
            t.code_metrics.tine_tokens,
            parity
        );
    }

    out
}

fn write_fuel_table<'a, I>(out: &mut String, rows: I)
where
    I: Iterator<Item = &'a TaskFuelProfile>,
{
    let _ = writeln!(
        out,
        "| Task | Category | Total Fuel | Max Call Fuel | Peak Mem (B) | Top Fn |"
    );
    let _ = writeln!(
        out,
        "|---|---|---:|---:|---:|---|"
    );
    for f in rows {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} | {} |",
            f.task_id,
            f.category,
            f.total_fuel,
            f.max_single_call_fuel,
            f.peak_memory_bytes,
            f.top_fn.as_deref().unwrap_or("-")
        );
    }
}

fn pass_str(ok: bool) -> &'static str {
    if ok { "PASS" } else { "FAIL" }
}

fn pct(part: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        (part as f64 / total as f64) * 100.0
    }
}

fn mean_u64(vals: &[u64]) -> f64 {
    if vals.is_empty() {
        0.0
    } else {
        let sum: u128 = vals.iter().map(|&v| v as u128).sum();
        sum as f64 / vals.len() as f64
    }
}

fn p95_u64(vals: &[u64]) -> u64 {
    if vals.is_empty() {
        return 0;
    }
    let mut sorted = vals.to_vec();
    sorted.sort_unstable();
    let idx = ((sorted.len() as f64 * 0.95).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn mean_usize(total_sum: usize, count: usize) -> f64 {
    if count == 0 {
        0.0
    } else {
        total_sum as f64 / count as f64
    }
}
