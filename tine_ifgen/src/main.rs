#![forbid(unsafe_code)]

//! CLI entrypoint for `tine_ifgen` (`cargo run -p tine_ifgen [-- --check] [--workspace DIR]`).

use std::env;
use std::path::{Path, PathBuf};
use std::process;
use tine_ifgen::{CX_SOURCE_REL_PATH, check_up_to_date, generate_all, generate_wire_doc};

fn default_workspace_root() -> PathBuf {
    if let Ok(cwd) = env::current_dir() {
        for ancestor in cwd.ancestors() {
            if ancestor.join(CX_SOURCE_REL_PATH).is_file() {
                return ancestor.to_path_buf();
            }
        }
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn main() {
    let mut check_only = false;
    let mut wire_only = false;
    let mut workspace: Option<PathBuf> = None;
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--check" => check_only = true,
            "--wire-only" => wire_only = true,
            "--workspace" => {
                let Some(path) = args.next() else {
                    eprintln!("error: --workspace requires a directory path");
                    process::exit(2);
                };
                workspace = Some(PathBuf::from(path));
            }
            "--help" | "-h" => {
                println!("Usage: tine_ifgen [--workspace <DIR>] [--check | --wire-only]");
                return;
            }
            other => {
                eprintln!("error: unknown argument `{other}`");
                process::exit(2);
            }
        }
    }

    let root = workspace.unwrap_or_else(default_workspace_root);

    if check_only {
        match check_up_to_date(&root) {
            Ok(stale) if stale.is_empty() => {
                println!("All generated Tine capability artifacts are up to date.");
            }
            Ok(stale) => {
                eprintln!("Out-of-date generated artifacts:");
                for path in stale {
                    eprintln!("  {}", path.display());
                }
                process::exit(1);
            }
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    } else if wire_only {
        match generate_wire_doc(&root) {
            Ok(path) => println!("generated {}", path.display()),
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    } else {
        match generate_all(&root) {
            Ok(paths) => {
                for path in paths {
                    println!("generated {}", path.display());
                }
            }
            Err(err) => {
                eprintln!("error: {err}");
                process::exit(1);
            }
        }
    }
}
