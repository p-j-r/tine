use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tine_bc::compile_program;
use tine_check::{CheckOptions, check_source};
use tine_std::host::{SimFixture, SimHost};
use tine_vm::{HeapObj, Value, Vm, VmLimits, VmOutcome};

#[derive(Debug, Deserialize)]
struct FixtureFile {
    #[serde(flatten)]
    sim: SimFixture,
    checker: CheckerSpec,
}

#[derive(Debug, Deserialize)]
struct CheckerSpec {
    #[serde(default)]
    stdout_contains: Vec<String>,
    #[serde(default)]
    stdout_not_contains: Vec<String>,
    #[serde(default)]
    work_files_exist: Vec<String>,
    #[serde(default)]
    work_file_contains: BTreeMap<String, serde_json::Value>,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("fixtures")
}

fn collect_task_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .expect("read fixtures dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("task_"))
                && p.join("solution.rs").exists()
        })
        .collect();
    dirs.sort();
    dirs
}

#[test]
fn run_all_55_fixtures_end_to_end() {
    let root = fixtures_dir();
    let dirs = collect_task_dirs(&root);
    assert_eq!(dirs.len(), 55, "expected 55 task fixtures in {root:?}");

    let mut pure_tasks_with_stats = 0usize;

    for dir in &dirs {
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>");
        let fixture_raw = fs::read_to_string(dir.join("fixture.json"))
            .unwrap_or_else(|e| panic!("{name}: read fixture.json: {e}"));
        let manifest: FixtureFile = serde_json::from_str(&fixture_raw)
            .unwrap_or_else(|e| panic!("{name}: parse fixture.json: {e}"));

        let src = fs::read_to_string(dir.join("solution.rs"))
            .unwrap_or_else(|e| panic!("{name}: read solution.rs: {e}"));

        let check_out = check_source(
            &src,
            CheckOptions {
                require_entrypoint: true,
                ..CheckOptions::all()
            },
        );
        assert!(
            !check_out.has_errors(),
            "{name}: tine_check failed:\n{}",
            check_out.render(name)
        );
        let module = compile_program(&check_out.program)
            .unwrap_or_else(|e| panic!("{name}: compile_program failed: {e}"));

        let host = SimHost::new(dir.join("repo"), manifest.sim.clone())
            .unwrap_or_else(|e| panic!("{name}: SimHost::new failed: {e}"));

        let mut vm = Vm::new(module, manifest.sim.allow_exec, VmLimits::default())
            .unwrap_or_else(|e| panic!("{name}: Vm::new failed: {e}"));

        let outcome = vm.run_with_backend(&host);
        let ret_val = match outcome {
            VmOutcome::Finished(v) => v,
            other => panic!("{name}: expected Finished, got {other:?}\nstdout:\n{}\nstderr:\n{}", vm.stdout, vm.stderr),
        };

        // Entrypoint `run` returns `tine_std::Result<()>`, which is `Ok(())`.
        let is_ok_unit = match ret_val {
            Value::Heap(hid) => matches!(
                vm.heap.get(hid).expect("ret HeapId"),
                HeapObj::Result(Ok(Value::Unit))
            ),
            _ => false,
        };
        assert!(
            is_ok_unit,
            "{name}: entrypoint returned non-Ok(()): {ret_val:?}\nstdout:\n{}",
            vm.stdout
        );

        for needle in &manifest.checker.stdout_contains {
            assert!(
                vm.stdout.contains(needle),
                "{name}: stdout missing expected substring `{needle}`\nactual stdout:\n{}",
                vm.stdout
            );
        }
        for forbidden in &manifest.checker.stdout_not_contains {
            assert!(
                !vm.stdout.contains(forbidden),
                "{name}: stdout unexpectedly contained `{forbidden}`\nactual stdout:\n{}",
                vm.stdout
            );
        }
        for rel_file in &manifest.checker.work_files_exist {
            let p = host.work_path().join(rel_file);
            assert!(
                p.is_file(),
                "{name}: expected work file `{rel_file}` missing at {p:?}"
            );
        }
        for (rel_file, expected) in &manifest.checker.work_file_contains {
            let p = host.work_path().join(rel_file);
            let contents = fs::read_to_string(&p)
                .unwrap_or_else(|e| panic!("{name}: read work file {rel_file}: {e}"));
            match expected {
                serde_json::Value::String(s) => assert!(
                    contents.contains(s),
                    "{name}: `{rel_file}` missing `{s}`\ncontents:\n{contents}"
                ),
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        let s = item.as_str().expect("string in work_file_contains array");
                        assert!(
                            contents.contains(s),
                            "{name}: `{rel_file}` missing `{s}`\ncontents:\n{contents}"
                        );
                    }
                }
                other => panic!("{name}: unexpected work_file_contains schema {other:?}"),
            }
        }

        if manifest.sim.category == "pure_compute" {
            let has_pure_calls = vm
                .fn_fuel_stats
                .iter()
                .any(|st| st.is_pure_fastpath_eligible && st.calls > 0 && st.total_fuel > 0);
            assert!(
                has_pure_calls,
                "{name}: pure_compute task should record non-zero pure helper fuel stats"
            );
            pure_tasks_with_stats += 1;
        }
        assert!(vm.fuel_used > 0, "{name}: fuel_used must be positive");
    }

    assert_eq!(pure_tasks_with_stats, 6, "tasks 45..=50 should all record pure compute stats");
}
