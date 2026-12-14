#![forbid(unsafe_code)]

//! `tine_bench` — Benchmark & parity runner across all Tine fixtures, comparing:
//! 1. Tine VM (`tine_check` -> `tine_bc` -> `tine_vm` + `SimHost`)
//! 2. Tine `rustc` + `SimHost` (`rustc --edition 2024 -C overflow-checks=yes`)

pub mod error;
pub mod fixture;
pub mod report;
pub mod runners;

pub use error::BenchError;
pub use fixture::{
    CheckValidation, CheckerContentSpec, CheckerSpec, LoadedFixture, TaskCodeMetrics,
    collect_work_files, discover_fixtures, estimate_tokens, load_fixture, validate_checker,
};
pub use report::{
    BenchReport, CategorySummary, RunnerKind, RunnerSummary, TargetCheck, TaskBenchResult,
    TaskFuelProfile, render_markdown, run_suite,
};
pub use runners::{RustcRunnerOutput, VmRunnerOutput, run_tine_rustc, run_tine_vm};
