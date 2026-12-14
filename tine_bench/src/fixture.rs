use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tine_std::host::SimFixture;

use crate::error::BenchError;

/// Allowed expectation value for a `checker.work_file_contains` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CheckerContentSpec {
    Single(String),
    Multiple(Vec<String>),
}

impl CheckerContentSpec {
    /// Returns all expected substrings as a slice.
    pub fn expected_substrings(&self) -> &[String] {
        match self {
            Self::Single(s) => std::slice::from_ref(s),
            Self::Multiple(vs) => vs.as_slice(),
        }
    }
}

/// Checker assertions defined in `fixture.json` under `"checker"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckerSpec {
    #[serde(default)]
    pub stdout_contains: Vec<String>,
    #[serde(default)]
    pub stdout_not_contains: Vec<String>,
    #[serde(default)]
    pub work_files_exist: Vec<String>,
    #[serde(default)]
    pub work_file_contains: BTreeMap<String, CheckerContentSpec>,
}

#[derive(Debug, Deserialize)]
struct FixtureJsonFile {
    #[serde(flatten)]
    sim: SimFixture,
    #[serde(default)]
    checker: CheckerSpec,
}

/// Complete loaded benchmark fixture from `fixtures/task_XX_<slug>/`.
#[derive(Debug, Clone)]
pub struct LoadedFixture {
    pub id: String,
    pub category: String,
    pub dir: PathBuf,
    pub repo_dir: PathBuf,
    pub sim_fixture: SimFixture,
    pub checker: CheckerSpec,
    pub solution_rs: String,
    pub code_metrics: TaskCodeMetrics,
}

/// Code size and approximate token counts for the Tine solution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskCodeMetrics {
    pub tine_bytes: usize,
    pub tine_tokens: usize,
}

/// Result of validating program stdout and `work/` outputs against [`CheckerSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckValidation {
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Estimates an approximate lexical token count (whitespace-delimited alphanumeric/underscore
/// identifiers plus individual punctuation characters) for comparing code compactness.
pub fn estimate_tokens(code: &str) -> usize {
    let mut tokens = 0usize;
    let mut in_word = false;

    for ch in code.chars() {
        if ch.is_whitespace() {
            in_word = false;
        } else if ch.is_ascii_alphanumeric() || ch == '_' {
            if !in_word {
                tokens += 1;
                in_word = true;
            }
        } else {
            in_word = false;
            tokens += 1;
        }
    }

    tokens
}

/// Discovers and lexicographically sorts all benchmark task fixture directories inside
/// `fixtures_dir` (requiring both `fixture.json` and `solution.rs`, so standalone demo
/// fixtures such as `task_vc_demo` are excluded from the benchmark suite).
pub fn discover_fixtures(fixtures_dir: &Path) -> Result<Vec<PathBuf>, BenchError> {
    if !fixtures_dir.is_dir() {
        return Err(BenchError::Fixture(format!(
            "fixtures directory does not exist: {}",
            fixtures_dir.display()
        )));
    }

    let mut dirs = Vec::new();
    for entry in fs::read_dir(fixtures_dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() && path.join("fixture.json").is_file() && path.join("solution.rs").is_file() {
            dirs.push(path);
        }
    }
    dirs.sort();
    Ok(dirs)
}

/// Loads a single benchmark fixture directory (`fixture.json`, `repo/`, `solution.rs`).
pub fn load_fixture(task_dir: &Path) -> Result<LoadedFixture, BenchError> {
    let fixture_json_path = task_dir.join("fixture.json");
    let raw_json = fs::read_to_string(&fixture_json_path).map_err(|e| {
        BenchError::Fixture(format!(
            "failed to read {}: {e}",
            fixture_json_path.display()
        ))
    })?;
    let parsed: FixtureJsonFile = serde_json::from_str(&raw_json).map_err(|e| {
        BenchError::Fixture(format!(
            "failed to parse {}: {e}",
            fixture_json_path.display()
        ))
    })?;

    let repo_dir = task_dir.join("repo");
    if !repo_dir.is_dir() {
        return Err(BenchError::Fixture(format!(
            "missing repo directory at {}",
            repo_dir.display()
        )));
    }

    let solution_rs = fs::read_to_string(task_dir.join("solution.rs"))?;

    let id = if parsed.sim.id.is_empty() {
        task_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string()
    } else {
        parsed.sim.id.clone()
    };
    let category = if parsed.sim.category.is_empty() {
        "uncategorized".to_string()
    } else {
        parsed.sim.category.clone()
    };

    let code_metrics = TaskCodeMetrics {
        tine_bytes: solution_rs.len(),
        tine_tokens: estimate_tokens(&solution_rs),
    };

    Ok(LoadedFixture {
        id,
        category,
        dir: task_dir.to_path_buf(),
        repo_dir,
        sim_fixture: parsed.sim,
        checker: parsed.checker,
        solution_rs,
        code_metrics,
    })
}

/// Validates captured `stdout` and `work/` files against a [`CheckerSpec`].
pub fn validate_checker(
    checker: &CheckerSpec,
    stdout: &str,
    work_files: &BTreeMap<String, Vec<u8>>,
) -> CheckValidation {
    let mut failures = Vec::new();

    for expected in &checker.stdout_contains {
        if !stdout.contains(expected) {
            failures.push(format!("stdout missing expected substring {expected:?}"));
        }
    }

    for forbidden in &checker.stdout_not_contains {
        if stdout.contains(forbidden) {
            failures.push(format!("stdout contains forbidden substring {forbidden:?}"));
        }
    }

    for rel in &checker.work_files_exist {
        let key = rel.replace('\\', "/");
        if !work_files.contains_key(&key) {
            failures.push(format!("missing required work file {key:?}"));
        }
    }

    for (rel, expected) in &checker.work_file_contains {
        let key = rel.replace('\\', "/");
        match work_files.get(&key) {
            None => match expected {
                CheckerContentSpec::Single(substr) => failures.push(format!(
                    "missing work file {key:?} (expected substring {substr:?})"
                )),
                CheckerContentSpec::Multiple(substrs) => failures.push(format!(
                    "missing work file {key:?} (expected substrings {substrs:?})"
                )),
            },
            Some(bytes) => {
                let text = String::from_utf8_lossy(bytes);
                for substr in expected.expected_substrings() {
                    if !text.contains(substr) {
                        failures.push(format!(
                            "work file {key:?} missing expected substring {substr:?}"
                        ));
                    }
                }
            }
        }
    }

    CheckValidation {
        passed: failures.is_empty(),
        failures,
    }
}

/// Recursively collects all regular files under `work_dir` keyed by relative `/`-separated path.
pub fn collect_work_files(work_dir: &Path) -> Result<BTreeMap<String, Vec<u8>>, BenchError> {
    let mut out = BTreeMap::new();
    if work_dir.exists() {
        collect_recursive(work_dir, work_dir, &mut out)?;
    }
    Ok(out)
}

fn collect_recursive(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, Vec<u8>>,
) -> Result<(), BenchError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_recursive(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path)?;
            out.insert(rel, bytes);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::discover_fixtures;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn discover_fixtures_skips_directories_without_solution_rs() {
        let tmp = TempDir::new().unwrap();
        let bench_dir = tmp.path().join("task_01_bench");
        let demo_dir = tmp.path().join("task_vc_demo");
        fs::create_dir_all(&bench_dir).unwrap();
        fs::create_dir_all(&demo_dir).unwrap();

        fs::write(bench_dir.join("fixture.json"), "{}").unwrap();
        fs::write(bench_dir.join("solution.rs"), "").unwrap();

        fs::write(demo_dir.join("fixture.json"), "{}").unwrap();
        fs::write(demo_dir.join("task.rs"), "").unwrap();

        let found = discover_fixtures(tmp.path()).unwrap();
        assert_eq!(found, vec![bench_dir]);
    }
}
