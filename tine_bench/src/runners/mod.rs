pub mod rustc;
pub mod vm;

pub use rustc::{RustcRunnerOutput, run_tine_rustc};
pub use vm::{VmRunnerOutput, run_tine_vm};
