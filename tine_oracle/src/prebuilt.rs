use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::OracleError;

/// Paths to the prebuilt `tine_std` (`--no-default-features --features test-host`) artifact
/// and its transitive dependency directory for fast `rustc` linking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrebuiltStd {
    pub rlib_path: PathBuf,
    pub deps_dir: PathBuf,
}

static PREBUILT_STD: OnceLock<Result<PrebuiltStd, String>> = OnceLock::new();

/// Returns the process-wide cached prebuilt `tine_std` (`test-host` feature only),
/// building it once via `cargo build -p tine_std --no-default-features --features test-host`.
pub fn prebuilt_tine_std() -> Result<&'static PrebuiltStd, OracleError> {
    let cached = PREBUILT_STD.get_or_init(|| build_tine_std_once().map_err(|e| e.to_string()));
    match cached {
        Ok(std_info) => Ok(std_info),
        Err(msg) => Err(OracleError::PrebuildFailed(msg.clone())),
    }
}

fn workspace_root() -> Result<PathBuf, OracleError> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            OracleError::PrebuildFailed("could not locate workspace root from CARGO_MANIFEST_DIR".into())
        })
}

fn build_tine_std_once() -> Result<PrebuiltStd, OracleError> {
    let root = workspace_root()?;
    let target_dir = root.join("target").join("oracle-std");
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());

    let output = Command::new(cargo)
        .current_dir(&root)
        .args([
            "build",
            "-p",
            "tine_std",
            "--no-default-features",
            "--features",
            "test-host",
            "--message-format=json",
            "--target-dir",
        ])
        .arg(&target_dir)
        .output()
        .map_err(|e| OracleError::PrebuildFailed(format!("failed to invoke cargo: {e}")))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(OracleError::PrebuildFailed(format!(
            "cargo build -p tine_std --no-default-features --features test-host failed ({}):\n{stderr}",
            output.status
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut rlib_path: Option<PathBuf> = None;

    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val["reason"].as_str() != Some("compiler-artifact") {
            continue;
        }
        if val["target"]["name"].as_str() != Some("tine_std") {
            continue;
        }
        if let Some(files) = val["filenames"].as_array() {
            for f in files {
                if let Some(s) = f.as_str()
                    && s.ends_with(".rlib")
                {
                    rlib_path = Some(PathBuf::from(s));
                    break;
                }
            }
        }
    }

    let rlib_path = rlib_path.ok_or_else(|| {
        OracleError::PrebuildFailed(
            "cargo build succeeded but did not emit a .rlib artifact for tine_std".into(),
        )
    })?;
    let deps_dir = rlib_path
        .parent()
        .ok_or_else(|| OracleError::PrebuildFailed("rlib path has no parent directory".into()))?
        .join("deps");

    if !rlib_path.is_file() {
        return Err(OracleError::PrebuildFailed(format!(
            "missing prebuilt tine_std rlib at {}",
            rlib_path.display()
        )));
    }
    if !deps_dir.is_dir() {
        return Err(OracleError::PrebuildFailed(format!(
            "missing prebuilt tine_std deps directory at {}",
            deps_dir.display()
        )));
    }

    Ok(PrebuiltStd {
        rlib_path,
        deps_dir,
    })
}
