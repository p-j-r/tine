#![forbid(unsafe_code)]

//! `tine_oracle` — Differential testing oracle comparing `tine_vm` against
//! `rustc --edition 2024 -C overflow-checks=yes` linked against `tine_std` (`test-host`).

#[cfg(test)]
mod guest_codec;
mod prebuilt;
mod runner;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use tine_check::Diagnostic;
use tine_std::TineError;
use tine_std::host::{HostCallLog, SimFixture};
use tine_vm::{LimitKind, VmLimits};

pub use prebuilt::{PrebuiltStd, prebuilt_tine_std};

/// Configuration options for differential runs.
#[derive(Debug, Clone)]
pub struct OracleOptions {
    pub allow_exec: bool,
    pub vm_limits: VmLimits,
}

impl Default for OracleOptions {
    fn default() -> Self {
        Self {
            allow_exec: true,
            vm_limits: VmLimits::default(),
        }
    }
}

/// Normalized execution outcome for both `tine_vm` and `rustc`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionOutcome {
    Ok,
    Err(TineError),
    Panic(String),
}

/// Observed metrics and output from executing a program in `tine_vm`.
#[derive(Debug, Clone)]
pub struct VmRunReport {
    pub stdout: String,
    pub stderr: String,
    pub outcome: ExecutionOutcome,
    pub host_log: HostCallLog,
    pub fuel_used: u64,
    pub peak_memory: u64,
}

/// Observed metrics and output from executing the same program compiled with `rustc`.
#[derive(Debug, Clone)]
pub struct RustcRunReport {
    pub stdout: String,
    pub stderr: String,
    pub outcome: ExecutionOutcome,
    pub exit_code: Option<i32>,
    pub replay_exhausted: bool,
    pub replay_remaining: usize,
}

/// Combined differential report produced by [`run_differential`] and [`run_differential_sim`].
#[derive(Debug, Clone)]
pub struct DifferentialReport {
    pub vm: VmRunReport,
    pub rustc: RustcRunReport,
    pub work_files: BTreeMap<String, Vec<u8>>,
}

/// Result of verifying that an invalid program is rejected by both `rustc` and `tine_check`.
#[derive(Debug, Clone)]
pub struct RejectionParityReport {
    pub rustc_stderr: String,
    pub tine_diagnostics: Vec<Diagnostic>,
}

/// Errors produced by `tine_oracle` during compilation, execution, or differential checking.
#[derive(Debug, Clone)]
pub enum OracleError {
    PrebuildFailed(String),
    TineCheckFailed(String),
    BytecodeCompileFailed(String),
    VmLimitExceeded(LimitKind),
    VmInternalError(String),
    SimHostError(String),
    RustcCompileFailed { stderr: String },
    RustcRunFailed(String),
    HostCallLogMismatch(String),
    DifferentialMismatch(String),
    ExpectedRustcRejection(String),
    MissingTineRejection { rustc_stderr: String },
    Io(String),
}

impl fmt::Display for OracleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PrebuildFailed(m) => write!(f, "prebuilding tine_std failed: {m}"),
            Self::TineCheckFailed(m) => write!(f, "tine_check failed:\n{m}"),
            Self::BytecodeCompileFailed(m) => write!(f, "tine_bc compile failed: {m}"),
            Self::VmLimitExceeded(k) => write!(f, "tine_vm hit limit: {k}"),
            Self::VmInternalError(m) => write!(f, "tine_vm internal error: {m}"),
            Self::SimHostError(m) => write!(f, "SimHost error: {m}"),
            Self::RustcCompileFailed { stderr } => {
                write!(f, "rustc compilation failed:\n{stderr}")
            }
            Self::RustcRunFailed(m) => write!(f, "rustc binary execution failed: {m}"),
            Self::HostCallLogMismatch(m) => write!(f, "host call log mismatch: {m}"),
            Self::DifferentialMismatch(m) => write!(f, "differential mismatch:\n{m}"),
            Self::ExpectedRustcRejection(src) => {
                write!(f, "expected rustc to reject snippet, but it compiled:\n{src}")
            }
            Self::MissingTineRejection { rustc_stderr } => write!(
                f,
                "rustc rejected program, but tine_check accepted it!\nrustc stderr:\n{rustc_stderr}"
            ),
            Self::Io(m) => write!(f, "I/O error: {m}"),
        }
    }
}

impl std::error::Error for OracleError {}

/// Runs `program_src` through `tine_vm` and `rustc` (`test-host`) against `ReplayHost(host_log)`,
/// asserting identical `stdout`, `stderr`, `outcome`, and 100% host-call sequence equivalence.
pub fn run_differential(
    program_src: &str,
    host_log: HostCallLog,
) -> Result<DifferentialReport, OracleError> {
    run_differential_with_options(program_src, host_log, OracleOptions::default())
}

/// Variant of [`run_differential`] accepting custom [`OracleOptions`].
pub fn run_differential_with_options(
    program_src: &str,
    host_log: HostCallLog,
    options: OracleOptions,
) -> Result<DifferentialReport, OracleError> {
    runner::run_differential_replay(program_src, host_log, options)
}

/// Runs `program_src` in `tine_vm` against [`tine_std::host::SimHost`] using `(repo_dir, sim_fixture)`,
/// records the resulting [`HostCallLog`], and verifies `rustc` (`test-host` + `ReplayHost`) matches
/// `stdout`, `stderr`, `outcome`, and every host call 1:1.
pub fn run_differential_sim(
    program_src: &str,
    repo_dir: &Path,
    sim_fixture: SimFixture,
) -> Result<DifferentialReport, OracleError> {
    run_differential_sim_with_options(program_src, repo_dir, sim_fixture, OracleOptions::default())
}

/// Variant of [`run_differential_sim`] accepting custom [`OracleOptions`].
pub fn run_differential_sim_with_options(
    program_src: &str,
    repo_dir: &Path,
    sim_fixture: SimFixture,
    options: OracleOptions,
) -> Result<DifferentialReport, OracleError> {
    runner::run_differential_sim_impl(program_src, repo_dir, sim_fixture, options)
}

/// Verifies that an invalid Rust snippet rejected by `rustc` is also rejected by `tine_check`
/// (library mode, without requiring `pub async fn run(cx: Cx) -> Result<()>`).
pub fn verify_rejection_parity(invalid_src: &str) -> Result<RejectionParityReport, OracleError> {
    runner::verify_rejection_parity_impl(invalid_src, false)
}

/// Verifies that an invalid full Tine program rejected by `rustc` is also rejected by `tine_check`
/// with `require_entrypoint: true`.
pub fn verify_entrypoint_rejection_parity(
    invalid_src: &str,
) -> Result<RejectionParityReport, OracleError> {
    runner::verify_rejection_parity_impl(invalid_src, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tine_std::host::HostCallRecord;
    use tine_std::json::Value as JsonValue;

    fn sample_vm(stdout: &str, stderr: &str, outcome: ExecutionOutcome) -> VmRunReport {
        VmRunReport {
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            outcome,
            host_log: HostCallLog::default(),
            fuel_used: 10,
            peak_memory: 128,
        }
    }

    fn sample_rustc(
        stdout: &str,
        stderr: &str,
        outcome: ExecutionOutcome,
        exhausted: bool,
    ) -> RustcRunReport {
        RustcRunReport {
            stdout: stdout.to_string(),
            stderr: stderr.to_string(),
            outcome,
            exit_code: Some(0),
            replay_exhausted: exhausted,
            replay_remaining: if exhausted { 0 } else { 1 },
        }
    }

    #[test]
    fn prebuilt_std_succeeds_and_is_cached() {
        let first = prebuilt_tine_std().expect("first prebuild");
        let second = prebuilt_tine_std().expect("cached prebuild");
        assert_eq!(first, second);
        assert!(first.rlib_path.is_file());
        assert!(!first.dep_dirs.is_empty());
        assert!(first.dep_dirs.iter().all(|d| d.is_dir()));
    }

    #[test]
    fn panic_message_matching_and_banner_stripping() {
        assert!(runner::panic_messages_match(
            "attempt to add with overflow",
            "attempt to add with overflow"
        ));
        assert!(runner::panic_messages_match(
            "assertion failed",
            "assertion failed: x == 42"
        ));
        assert!(runner::panic_messages_match(
            "start byte index 1 is not a char boundary; it is inside a multi-byte UTF-8 character",
            "start byte index 1 is not a char boundary; it is inside 'é' (bytes 0..2) of `héllo`"
        ));
        assert!(runner::panic_messages_match(
            "end byte index 2 is not a char boundary; it is inside a multi-byte UTF-8 character",
            "end byte index 2 is not a char boundary; it is inside 'é' (bytes 1..3 of string)"
        ));
        assert!(!runner::panic_messages_match(
            "start byte index 2 is not a char boundary; it is inside a multi-byte UTF-8 character",
            "end byte index 2 is not a char boundary; it is inside 'é' (bytes 1..3 of string)"
        ));
        assert!(!runner::panic_messages_match(
            "end byte index 2 is not a char boundary; it is inside a multi-byte UTF-8 character",
            "end byte index 3 is not a char boundary; it is inside 'é' (bytes 1..3 of string)"
        ));
        assert!(runner::panic_messages_match(
            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 1",
            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 1"
        ));
        assert!(!runner::panic_messages_match(
            "from_ascii_radix: radix must lie in the range `[2, 36]` - found 1",
            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 1"
        ));
        assert!(!runner::panic_messages_match(
            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 1",
            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 37"
        ));
        assert!(runner::panic_messages_match(
            "range end index 10 out of range for slice of length 3",
            "byte index 10 is out of bounds of `abc`"
        ));
        assert!(!runner::panic_messages_match(
            "range end index 10 out of range for slice of length 3",
            "byte index 9 is out of bounds of `abc`"
        ));
        assert!(runner::panic_messages_match(
            "range end index 10 out of range for slice of length 3",
            "end byte index 10 is out of bounds for string of length 3"
        ));
        assert!(!runner::panic_messages_match(
            "range end index 10 out of range for slice of length 3",
            "end byte index 9 is out of bounds for string of length 3"
        ));
        assert!(runner::panic_messages_match(
            "slice index starts at 2 but ends at 1",
            "begin <= end (2 <= 1) when slicing `abc`"
        ));
        assert!(!runner::panic_messages_match(
            "attempt to add with overflow",
            "attempt to subtract with overflow"
        ));
        assert!(!runner::panic_messages_match(
            "explicit panic",
            "other panic"
        ));

        let raw_stderr = "guest line\nthread 'main' panicked at src/main.rs:10:5:\nexplicit panic\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n";
        assert_eq!(runner::strip_rustc_panic_banner(raw_stderr), "guest line\n");
    }

    #[test]
    fn verify_parity_catches_stdout_stderr_outcome_and_replay_mismatches() {
        let vm = sample_vm("ok\n", "", ExecutionOutcome::Ok);
        let rc = sample_rustc("ok\n", "", ExecutionOutcome::Ok, true);
        assert!(runner::verify_parity(&vm, &rc).is_ok());

        let rc_bad_stdout = sample_rustc("nope\n", "", ExecutionOutcome::Ok, true);
        assert!(matches!(
            runner::verify_parity(&vm, &rc_bad_stdout),
            Err(OracleError::DifferentialMismatch(_))
        ));

        let rc_bad_stderr = sample_rustc("ok\n", "extra\n", ExecutionOutcome::Ok, true);
        assert!(matches!(
            runner::verify_parity(&vm, &rc_bad_stderr),
            Err(OracleError::DifferentialMismatch(_))
        ));

        let rc_bad_outcome = sample_rustc(
            "ok\n",
            "",
            ExecutionOutcome::Err(TineError::Custom("err".into())),
            true,
        );
        assert!(matches!(
            runner::verify_parity(&vm, &rc_bad_outcome),
            Err(OracleError::DifferentialMismatch(_))
        ));

        let rc_unexhausted = sample_rustc("ok\n", "", ExecutionOutcome::Ok, false);
        assert!(matches!(
            runner::verify_parity(&vm, &rc_unexhausted),
            Err(OracleError::HostCallLogMismatch(_))
        ));
    }

    #[test]
    fn replay_mismatch_with_ignored_result_is_caught() {
        let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.clock.now().await;
    Ok(())
}
"#;
        // Log expects `rand.u64`, but program calls `clock.now` and discards Err!
        let bad_log = HostCallLog {
            records: vec![HostCallRecord {
                capability: "rand".to_string(),
                method: "u64".to_string(),
                args: JsonValue::Object(BTreeMap::new()),
                result: Ok(JsonValue::String("42".to_string())),
            }],
        };
        let err = run_differential(src, bad_log).expect_err("must reject mismatch");
        assert!(
            matches!(err, OracleError::HostCallLogMismatch(_)),
            "expected HostCallLogMismatch, got {err:?}"
        );
    }

    #[test]
    fn host_log_with_ok_and_err_records_matches_differential() {
        let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let missing = cx.repo.read_to_string("missing.txt").await;
    assert!(missing.is_err());
    let now = cx.clock.now().await?;
    println!("now={now}");
    Ok(())
}
"#;
        let mut read_args = BTreeMap::new();
        read_args.insert("path".to_string(), JsonValue::String("missing.txt".into()));
        read_args.insert("root".to_string(), JsonValue::String(".".into()));

        let log = HostCallLog {
            records: vec![
                HostCallRecord {
                    capability: "repo".to_string(),
                    method: "read_to_string".to_string(),
                    args: JsonValue::Object(read_args),
                    result: Err(TineError::NotFound("no such file".into())),
                },
                HostCallRecord {
                    capability: "clock".to_string(),
                    method: "now".to_string(),
                    args: JsonValue::Object(BTreeMap::new()),
                    result: Ok(JsonValue::Int(12345)),
                },
            ],
        };
        let rep = run_differential(src, log.clone()).expect("differential run");
        assert_eq!(rep.vm.host_log, log);
        assert_eq!(rep.vm.stdout, "now=12345\n");
        assert!(rep.rustc.replay_exhausted);
    }

    #[test]
    fn tine_error_variant_roundtrip() {
        for variant in [
            "Io",
            "PermissionDenied",
            "NotFound",
            "InvalidInput",
            "Json",
            "Regex",
            "Csv",
            "Patch",
            "Host",
            "Limit",
            "Conflict",
            "Rejected",
            "TooLarge",
            "Unavailable",
            "Other",
            "Custom",
        ] {
            assert!(runner::build_tine_error(variant, "msg".into()).is_ok());
        }
        assert!(runner::build_tine_error("Bogus", "msg".into()).is_err());
    }
}
