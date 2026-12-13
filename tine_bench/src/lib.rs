#![forbid(unsafe_code)]

//! `tine_bench` — §7 benchmark & learning runner across all Tine fixtures, comparing:
//! 1. Tine VM (`tine_check` -> `tine_bc` -> `tine_vm` + `SimHost`)
//! 2. Tine `rustc` + `SimHost` (`rustc --edition 2024 -C overflow-checks=yes`)
//! 3. JavaScript baseline (`node` + self-contained Tine JS runtime)
//! 4. Bash baseline (`bash` + stateful `eh` stub CLI)

pub mod error;
pub mod fixture;
pub mod report;
pub mod runners;

pub use error::BenchError;
pub use fixture::{
    CheckValidation, CheckerSpec, LoadedFixture, TaskCodeMetrics, collect_work_files,
    discover_fixtures, estimate_tokens, load_fixture, validate_checker,
};
pub use report::{
    BenchReport, CategorySummary, RunnerKind, RunnerSummary, SECTION_4_5_MIN_CALL_FUEL,
    SECTION_4_5_MIN_RUN_SHARE, Section7TargetCheck, TaskBenchResult, TaskFuelProfile,
    render_markdown, run_suite,
};
pub use runners::{
    BaselineRunnerOutput, RustcRunnerOutput, VmRunnerOutput, assemble_js_script,
    run_bash_baseline, run_js_baseline, run_tine_rustc, run_tine_vm,
};
