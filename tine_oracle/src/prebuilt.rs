use std::collections::BTreeSet;
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use crate::OracleError;

/// Paths to the prebuilt `tine_std` (`--no-default-features --features test-host`) artifact
/// and its transitive dependency directories for fast `rustc` linking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrebuiltStd {
    pub rlib_path: PathBuf,
    pub dep_dirs: Vec<PathBuf>,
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
    let prebuilt = parse_cargo_artifacts(&stdout)?;

    if !prebuilt.rlib_path.is_file() {
        return Err(OracleError::PrebuildFailed(format!(
            "missing prebuilt tine_std rlib at {}",
            prebuilt.rlib_path.display()
        )));
    }

    for dir in &prebuilt.dep_dirs {
        if !dir.is_dir() {
            return Err(OracleError::PrebuildFailed(format!(
                "missing prebuilt tine_std dependency directory at {}",
                dir.display()
            )));
        }
    }

    Ok(prebuilt)
}

fn is_rustc_dep_artifact(path: &str) -> bool {
    path.ends_with(".rlib")
        || path.ends_with(".rmeta")
        || path.ends_with(".so")
        || path.ends_with(".dylib")
        || path.ends_with(".dll")
}

fn parse_cargo_artifacts(stdout: &str) -> Result<PrebuiltStd, OracleError> {
    let mut rlib_path: Option<PathBuf> = None;
    let mut dep_dirs_set: BTreeSet<PathBuf> = BTreeSet::new();

    for line in stdout.lines() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if val["reason"].as_str() != Some("compiler-artifact") {
            continue;
        }
        let is_tine_std = val["target"]["name"].as_str() == Some("tine_std");
        if let Some(files) = val["filenames"].as_array() {
            for f in files {
                let Some(s) = f.as_str() else {
                    continue;
                };
                if is_rustc_dep_artifact(s) {
                    let path = PathBuf::from(s);
                    if let Some(parent) = path.parent() {
                        dep_dirs_set.insert(parent.to_path_buf());
                    }
                    if is_tine_std && s.ends_with(".rlib") {
                        rlib_path = Some(path);
                    }
                }
            }
        }
    }

    let rlib_path = rlib_path.ok_or_else(|| {
        OracleError::PrebuildFailed(
            "cargo build succeeded but did not emit a .rlib artifact for tine_std".into(),
        )
    })?;

    let dep_dirs: Vec<PathBuf> = dep_dirs_set.into_iter().collect();
    if dep_dirs.is_empty() {
        return Err(OracleError::PrebuildFailed(
            "cargo build did not emit any .rlib/.rmeta/proc-macro dependency directories".into(),
        ));
    }

    Ok(PrebuiltStd {
        rlib_path,
        dep_dirs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cargo_artifacts_includes_proc_macro_dirs_for_cargo_1_100_layout() {
        let json_stream = [
            r#"{"reason":"compiler-artifact","target":{"name":"serde_derive","kind":["proc-macro"]},"filenames":["/ws/target/oracle-std/debug/build/serde_derive/1111/out/libserde_derive.so"]}"#,
            r#"{"reason":"compiler-artifact","target":{"name":"rustversion","kind":["proc-macro"]},"filenames":["/ws/target/oracle-std/debug/build/rustversion/2222/out/librustversion.dylib"]}"#,
            r#"{"reason":"compiler-artifact","target":{"name":"win_macro","kind":["proc-macro"]},"filenames":["/ws/target/oracle-std/debug/build/win_macro/3333/out/win_macro.dll"]}"#,
            r#"{"reason":"compiler-artifact","target":{"name":"serde","kind":["lib"]},"filenames":["/ws/target/oracle-std/debug/build/serde/4444/out/libserde.rlib","/ws/target/oracle-std/debug/build/serde/4444/out/libserde.rmeta"]}"#,
            r#"{"reason":"compiler-artifact","target":{"name":"tine_std","kind":["lib"]},"filenames":["/ws/target/oracle-std/debug/libtine_std.rlib","/ws/target/oracle-std/debug/build/tine_std/5555/out/libtine_std.rmeta"]}"#,
        ]
        .join("\n");

        let parsed = parse_cargo_artifacts(&json_stream).expect("parse simulated Cargo 1.100 JSON");
        assert_eq!(
            parsed.rlib_path,
            PathBuf::from("/ws/target/oracle-std/debug/libtine_std.rlib")
        );
        for expected in [
            "/ws/target/oracle-std/debug/build/serde_derive/1111/out",
            "/ws/target/oracle-std/debug/build/rustversion/2222/out",
            "/ws/target/oracle-std/debug/build/win_macro/3333/out",
            "/ws/target/oracle-std/debug/build/serde/4444/out",
            "/ws/target/oracle-std/debug/build/tine_std/5555/out",
            "/ws/target/oracle-std/debug",
        ] {
            assert!(
                parsed.dep_dirs.contains(&PathBuf::from(expected)),
                "missing expected dep dir {expected} in {:?}",
                parsed.dep_dirs
            );
        }
    }
}
