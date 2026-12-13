use std::env;
use std::fs;
use std::process::Command;
use std::time::Instant;

use tempfile::TempDir;

use crate::error::BenchError;
use crate::fixture::{LoadedFixture, collect_work_files, validate_checker};
use crate::runners::js::BaselineRunnerOutput;

const EH_STUB_PY: &str = include_str!("eh_stub.py");

/// Executes a fixture's `baseline.sh` under `bash` backed by the stateful `eh` stub CLI.
pub fn run_bash_baseline(fixture: &LoadedFixture) -> Result<BaselineRunnerOutput, BenchError> {
    let tmp = TempDir::new()?;
    let bin_dir = tmp.path().join("bin");
    let work_dir = tmp.path().join("work");
    fs::create_dir_all(&bin_dir)?;
    fs::create_dir_all(&work_dir)?;

    let eh_path = bin_dir.join("eh");
    fs::write(&eh_path, EH_STUB_PY)?;
    make_executable(&eh_path)?;

    let state_path = tmp.path().join("eh_state.json");
    let initial_state = serde_json::json!({
        "fixture": &fixture.sim_fixture,
        "clock_ms": fixture.sim_fixture.clock_seed,
        "rng_state": fixture.sim_fixture.rand_seed,
        "next_agent_id": 1,
        "spawned": {},
        "agent_messages": {},
        "transcript": fixture.sim_fixture.transcript_initial,
    });
    fs::write(&state_path, serde_json::to_string(&initial_state)?)?;

    let script_path = tmp.path().join("baseline.sh");
    fs::write(&script_path, &fixture.baseline_sh)?;
    make_executable(&script_path)?;

    let repo_canon = fs::canonicalize(&fixture.repo_dir)?;
    let work_canon = fs::canonicalize(&work_dir)?;

    let orig_path = env::var_os("PATH").unwrap_or_default();
    let mut path_entries = vec![bin_dir.clone()];
    path_entries.extend(env::split_paths(&orig_path));
    let joined_path = env::join_paths(path_entries)
        .map_err(|e| BenchError::Runner(format!("failed to construct PATH: {e}")))?;

    let bash = env::var_os("BASH").unwrap_or_else(|| "bash".into());
    let t_run = Instant::now();
    let out = Command::new(bash)
        .arg(&script_path)
        .current_dir(&work_canon)
        .env("PATH", joined_path)
        .env("EH_REPO_DIR", &repo_canon)
        .env("EH_WORK_DIR", &work_canon)
        .env("EH_CLI", &eh_path)
        .env("EH_STATE_FILE", &state_path)
        .output()
        .map_err(|e| BenchError::Runner(format!("failed to invoke bash: {e}")))?;
    let run_us = t_run.elapsed().as_micros() as u64;

    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let work_files = collect_work_files(&work_canon)?;

    let mut error = if out.status.success() {
        None
    } else {
        Some(format!(
            "bash exited with {}: {}",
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

#[cfg(unix)]
fn make_executable(path: &std::path::Path) -> Result<(), BenchError> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms)?;
    Ok(())
}

#[cfg(not(unix))]
fn make_executable(_path: &std::path::Path) -> Result<(), BenchError> {
    Ok(())
}
