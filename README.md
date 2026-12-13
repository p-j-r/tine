# Tine

**Agents write Rust. Tine runs it in a sandbox you can pause, save and replay.**

[![CI](https://github.com/p-j-r/tine/actions/workflows/ci.yml/badge.svg)](https://github.com/p-j-r/tine/actions/workflows/ci.yml?query=branch%3Amain)

Language models already write good Rust. Tine accepts a strict subset of it and runs it in a small virtual machine, so a coordinator can drive hundreds of agents without starting a process for each step. Checking a program takes about 3 ms; a typical coordination program from the benchmark runs in 1–2 ms.

A Tine program starts with nothing. Everything it may touch arrives as a handle on `cx`: a read-only view of a repository, a scratch folder, the right to spawn agents within a budget. Handles can be narrowed and passed on, but never forged.

And it stays Rust. Compile the same program with `rustc` and you get the same output, which is exactly how Tine is tested.

## Install

```bash
cargo install --git https://github.com/p-j-r/tine tine_cli
```

## Example

Asked for the three biggest Rust files in a repository, a model might write:

```rust
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut sizes = Vec::new();
    for path in cx.repo.glob("**/*.rs").await? {
        let lines = cx.repo.read_to_string(&path).await?.lines().count();
        sizes.push((lines, path));
    }
    sizes.sort();
    sizes.reverse();
    for (lines, path) in sizes.iter().take(3) {
        println!("{lines:>6}  {path}");
    }
    Ok(())
}
```

```console
$ tine run biggest.rs --repo .
  8590  tine_check/src/infer.rs
  7842  tine_vm/src/vm.rs
  7203  tine_bc/src/compile.rs
```

`--repo` decides what `cx.repo` can see, and the program has no other way to look at files. Reaching for `std::fs` fails at the check, with a hint:

```console
$ tine check bad.rs
error[T0005]: path `std::fs::read_to_string` is forbidden in Tine
 --> bad.rs:4:16
  |
4 |     let text = std::fs::read_to_string("/etc/passwd")?;
  |                ^^^^^^^^^^^^^^^^^^^^^^^
  = help: use `cx.repo.read_to_string(...)` or `cx.work.write(...)` instead of `std::fs`
```

## Fanning out to agents

Tine was built for the `eh` agent harness, where one coordinator program hands work to many agents. Here, each Rust module goes to its own agent, which can read only that one file:

```rust
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let modules: Vec<String> = cx.repo.glob("src/**/*.rs").await?;
    let mut handles = Vec::new();
    for m in &modules {
        let grant = cx.repo.file(m).await?.read_only();
        let task = Task::new(format!("Audit {m} for unsafe SQL"))
            .budget_microusd(500_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let flagged = reports.iter().filter(|r| matches!(r, Ok(rep) if rep.found())).count();
    println!("{flagged} of {} modules flagged", modules.len());
    Ok(())
}
```

While the agents work, the coordinator can be saved to bytes and resumed when their reports arrive. Outside `eh`, `tine run --fixture` plays the agents' part with scripted replies, so the program runs as-is: `tine run audit.rs --fixture fixtures/task_01_sql_audit` prints `2 of 4 modules flagged`.

## Guarantees

- **No ambient authority.** There are no free functions for files, network, time, environment or processes. Every effect goes through a `cx` handle, and handles can only be narrowed, never forged.
- **Bounded.** Instruction fuel, memory, recursion depth, output size and host calls are all limited. Running out is an error the model can read, not a crash.
- **Deterministic.** Hash maps use a fixed hasher; time and randomness come from `cx` and are logged. A recorded run replays exactly.
- **Pausable.** A program waiting on agents can be snapshotted to bytes (versioned format, BLAKE3 checksum, HMAC added by the host) and resumed later, on another machine.
- **Checked against `rustc`.** A differential oracle runs programs both in the VM and as native Rust and compares the results.

## Capabilities

| Handle | Gives |
|---|---|
| `cx.repo` | Read-only access to a workspace (`glob`, `read`, `read_dir`, `file`, `subdir`) |
| `cx.work` | A read-write scratch folder for the run |
| `cx.agents` | Spawn child agents, send to them, wait for them (`join_all`, `join_any`) |
| `cx.judge` | Quick yes/no questions to a small model |
| `cx.exec` | Bash jobs in the harness's execution pool, when the grant allows it |
| `cx.transcript` | Read and propose edits to the session transcript |
| `cx.vc` | Server-side version control in Wot repositories: read, search, diff, log, blame, commit, check, submit |
| `cx.clock`, `cx.rand` | Time and randomness, recorded for replay |

The full, generated API reference is [`docs/generated/rust_tool_doc.md`](docs/generated/rust_tool_doc.md).

## Requirements

- Rust stable with edition 2024 (CI uses the latest stable).
- `rustc` on `PATH`, for the oracle and the compiled fast path.
- For the benchmark tests in `tine_bench`: Node.js, Bash, `jq` and Python 3.

## More commands

```bash
# From a checkout, install the `tine` command
cargo install --path tine_cli

# Check a program (parse, subset lint, types, borrows)
tine check fixtures/task_01_sql_audit/solution.rs

# Run it against a fixture, and record a replay log
tine run fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit --record /tmp/sql_audit.jsonl

# Replay it exactly, and compare with rustc
tine replay fixtures/task_01_sql_audit/solution.rs \
  --log /tmp/sql_audit.jsonl --oracle

# Run with a copy-on-write overlay over cx.repo, and write what changed
tine run fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit --overlay --overlay-manifest /tmp/manifest.json

# Run the 50-task benchmark suite
tine bench --fixtures fixtures \
  --out docs/bench-report.md --json-out docs/bench-report.json
```

Other commands: `tine snap` (inspect, migrate, sign and verify snapshots), `tine serve` (the `eh-tine` protocol over stdin and stdout), `tine ifgen` (regenerate or check the generated interface files) and `tine oracle`.

## Development

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo check --manifest-path fuzz/Cargo.toml
cargo run -p tine_cli -- ifgen --check   # generated files match tine_std/src/cx.rs
```

## Crates

| Crate | Milestone | What it does |
|---|---|---|
| [`tine_std`](tine_std/src/lib.rs) | T0 | The standard library and the `Cx` capabilities, including `cx.vc`; deterministic `HashMap`/`HashSet`; `json`, `regex`, `diff`, `path`, `csv`, `hash`; the simulated and replay hosts |
| [`tine_syntax`](tine_syntax/src/lib.rs) | T1 | Lossless, error-tolerant Rust 2024 parser (built on `ra_ap_syntax`) |
| [`tine_ifgen`](tine_ifgen/src/lib.rs) | T0 | Generates the checker's capability table, the Erlang dispatch table and the tool reference from `tine_std/src/cx.rs` |
| [`tine_check`](tine_check/src/lib.rs) | T1, T2, T7 | Subset lints (`T0001`–`T0015`), type inference, traits, monomorphization, the local borrow checker (`T0201`–`T0205`), library modules, purity analysis |
| [`tine_bc`](tine_bc/src/lib.rs) | T3 | Register bytecode (72 opcodes), compiler, binary format, `blake3:` hashes |
| [`tine_vm`](tine_vm/src/lib.rs) | T3, T4, T7 | Non-recursive VM, metered heap, fuel and per-function profiles, opaque capabilities, suspend and resume |
| [`tine_snap`](tine_snap/src/lib.rs) | T5 | Snapshot format (V1, V2 and the migration between them), checksums, HMAC helpers, JSONL replay logs |
| [`tine_oracle`](tine_oracle/src/lib.rs) | T3, T5, T6 | Differential testing against `rustc --edition 2024 -C overflow-checks=yes` |
| [`tine_host`](tine_host/src/lib.rs) | T4, T6, T7 | The `eh-tine` server: framed protocol, confined local `repo`/`work`/`clock`/`rand`, copy-on-write overlays, forwarding host calls to the harness, `cx.vc` grant narrowing and Wot error mapping, library modules, the compiled fast path with 20-call shadow checks |
| [`tine_bench`](tine_bench/src/lib.rs) | T1, T4, T6 | The 50-task benchmark (Tine VM, Tine under `rustc`, Node.js, Bash) |
| [`tine_cli`](tine_cli/src/main.rs) | T4–T7 | The `tine` command |
| [`fuzz`](fuzz/Cargo.toml) | T6 | `cargo-fuzz` targets for the parser, checker, bytecode, VM, snapshots and frames |

## Status

All milestones, T0 to T7, are implemented in a first version. Known gaps:

- **The compiled fast path runs native binaries.** The design runs compiled helpers in Wasmtime inside the VM's sandbox, with fuel and memory limits. This version compiles them with `rustc` to native executables and runs them as child processes, with no sandbox and no fuel or memory limits; the Wasmtime runner (`--features wasm-fastpath`) is a stub. It is on by default (`FastPathConfig::enabled`), and its cache lives in the system temp folder.
- **CI is failing** on the current stable Rust: the oracle's prebuilt `tine_std` step can't find `target/oracle-std/debug/deps` (Rust 1.100), so the 50-task suite test fails.

## Documentation

- [`docs/tine-spec-v1.md`](docs/tine-spec-v1.md): the frozen v1 specification, with the decisions on open questions.
- [`DECISIONS.md`](DECISIONS.md): the decision log.
- [`docs/bench-report.md`](docs/bench-report.md): benchmark results and fuel profiles.
- [`fixtures/README.md`](fixtures/README.md): the 50 benchmark tasks.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
