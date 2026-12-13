use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use tempfile::TempDir;

use crate::error::BenchError;
use crate::fixture::{LoadedFixture, collect_work_files, validate_checker};

const JS_HARNESS_TEMPLATE: &str = include_str!("js_harness.js");
const INJECTION_MARKER: &str = "// __TINE_BENCH_BASELINE_JS__";

/// Execution output from running a baseline (`baseline.js` or `baseline.sh`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineRunnerOutput {
    pub pass: bool,
    pub run_us: u64,
    pub stdout: String,
    pub stderr: String,
    #[serde(skip)]
    pub work_files: BTreeMap<String, Vec<u8>>,
    pub error: Option<String>,
}

/// Executes a fixture's `baseline.js` under Node.js using the self-contained Tine JS runtime.
pub fn run_js_baseline(fixture: &LoadedFixture) -> Result<BaselineRunnerOutput, BenchError> {
    let tmp = TempDir::new()?;
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&work_dir)?;

    let cfg_path = tmp.path().join("config.json");
    let script_path = tmp.path().join("run_baseline.cjs");

    let cfg = serde_json::json!({
        "repoDir": fs::canonicalize(&fixture.repo_dir)?,
        "workDir": fs::canonicalize(&work_dir)?,
        "fixture": &fixture.sim_fixture,
    });
    fs::write(&cfg_path, serde_json::to_string(&cfg)?)?;

    let script = assemble_js_script(&fixture.baseline_js)?;
    fs::write(&script_path, script)?;

    let node = env::var_os("NODE").unwrap_or_else(|| "node".into());
    let t_run = Instant::now();
    let out = Command::new(node)
        .arg(&script_path)
        .current_dir(&work_dir)
        .env("TINE_JS_CONFIG", &cfg_path)
        .output()
        .map_err(|e| BenchError::Runner(format!("failed to invoke node: {e}")))?;
    let run_us = t_run.elapsed().as_micros() as u64;

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let work_files = collect_work_files(&work_dir)?;

    let mut error = if out.status.success() {
        None
    } else {
        Some(format!(
            "node exited with {}: {}",
            out.status,
            stderr.trim()
        ))
    };

    let validation = validate_checker(&fixture.checker, &stdout, &work_files);
    if error.is_none() && !validation.passed {
        error = Some(format!(
            "checker validation failed: {}",
            validation.failures.join("; ")
        ));
    }

    let pass = error.is_none() && validation.passed;
    Ok(BaselineRunnerOutput {
        pass,
        run_us,
        stdout,
        stderr,
        work_files,
        error,
    })
}

/// Builds a standalone `.cjs` script from the embedded JS runtime harness and `baseline_js`.
pub fn assemble_js_script(baseline_js: &str) -> Result<String, BenchError> {
    if !JS_HARNESS_TEMPLATE.contains(INJECTION_MARKER) {
        return Err(BenchError::Runner(
            "js_harness.js missing injection marker".to_string(),
        ));
    }
    Ok(JS_HARNESS_TEMPLATE.replace(INJECTION_MARKER, baseline_js))
}
