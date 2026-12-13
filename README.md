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

Wot (`cx.vc`) is Tine's default repository interface. Asked to audit a Wot repository for unsafe SQL patterns, a model might write:

```rust
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?.read_only();
    let hits = tree.search(r"execute\(.*format!", Some(vec!["src".to_string()])).await?;
    for h in &hits {
        let bytes = tree.read(&h.path).await?;
        println!("{}:{} ({} bytes)  {}", h.path, h.line_no, bytes.len(), h.text);
    }
    Ok(())
}
```

Reaching for ambient `std::fs` fails at `tine check`, pointing to `cx.vc` / `cx.work` by default (or `cx.repo` in local mode):

```console
$ tine check bad.rs
error[T0005]: path `std::fs::read_to_string` is forbidden in Tine
 --> bad.rs:4:16
  |
4 |     let text = std::fs::read_to_string("/etc/passwd")?;
  |                ^^^^^^^^^^^^^^^^^^^^^^^
  = help: use `cx.vc.repo(...).at(...).read(...)` (Wot) or `cx.work.write(...)` instead of `std::fs` (or pass `--profile local` / `--repo` for `cx.repo`)
```

Local workspaces and Git checkouts work seamlessly too — passing `--repo <dir>`, `--fixture <dir>`, or `--profile local` auto-enables `cx.repo`. Asked for the three biggest Rust files in a local repo, a model might write:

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

`--repo` decides what `cx.repo` can see, and `--fixture` supplies scripted harness replies for local runs.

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
| `cx.vc` | Server-side version control in Wot repositories (**default**): read, search, diff, log, blame, commit, check, submit |
| `cx.repo` | Read-only access to a local workspace (`glob`, `read`, `read_dir`, `file`, `subdir`; enabled by `--repo`, `--fixture`, `--profile local`, or `grant.repo_dir`) |
| `cx.work` | A read-write scratch folder for the run |
| `cx.agents` | Spawn child agents, send to them, wait for them (`join_all`, `join_any`) |
| `cx.judge` | Quick yes/no questions to a small model |
| `cx.exec` | Bash jobs in the harness's execution pool, when the grant allows it |
| `cx.transcript` | Read and propose edits to the session transcript |
| `cx.clock`, `cx.rand` | Time and randomness, recorded for replay |

The full, generated API reference is [`docs/generated/rust_tool_doc.md`](docs/generated/rust_tool_doc.md).

## Requirements

- Rust 1.100+ with edition 2024 (MSRV 1.100; CI uses the latest stable).
- `rustc` on `PATH` (only needed for `tine-dev oracle` and the opt-in compiled fast path).
- For the benchmark tests in `tine_bench`: Node.js, Bash, `jq` and Python 3.

## More commands

```bash
# From a checkout, install the slim `tine` binary
cargo install --path tine_cli

# Check a program (Wot `cx.vc` default, read-only Wot, or local `cx.repo`)
tine check audit.rs
tine check audit.rs --profile wot-ro
tine check fixtures/task_01_sql_audit/solution.rs --profile local

# Run against a fixture, and record a replay log
tine run fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit --record /tmp/sql_audit.jsonl

# Replay a recorded run deterministically
tine replay fixtures/task_01_sql_audit/solution.rs --log /tmp/sql_audit.jsonl

# Run with a copy-on-write overlay over cx.repo, and write what changed
tine run fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit --overlay --overlay-manifest /tmp/manifest.json

# Inspect, migrate, sign and verify binary snapshots
tine snap inspect state.snap --json

# Serve the `eh-tine` protocol for an Erlang Port (fds 3 & 4) or over stdin/stdout
tine serve --nouse-stdio
```

Maintainer commands live in `tine-dev` (`cargo run -p tine_dev -- ...`):

```bash
# Run the 55-task benchmark suite, differential oracle, or interface generator
cargo run -p tine_dev -- bench --fixtures fixtures \
  --out docs/bench-report.md --json-out docs/bench-report.json
cargo run -p tine_dev -- oracle fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit
cargo run -p tine_dev -- replay fixtures/task_01_sql_audit/solution.rs \
  --log /tmp/sql_audit.jsonl --oracle
cargo run -p tine_dev -- ifgen --check
```

## Development

```bash
cargo test --workspace
cargo test -p tine_host --features wasm-fastpath
cargo clippy --workspace --all-targets -- -D warnings
cargo check --manifest-path fuzz/Cargo.toml
cargo run -p tine_dev -- ifgen --check   # generated files match tine_std/src/cx.rs
```

## Crates

| Crate | Milestone | What it does |
|---|---|---|
| [`tine_proto`](tine_proto/src/lib.rs) | R2 | Dependency-light `eh-tine` wire codec (JSON & ETF), `CapProfile` bitmasks, request/grant schemas, and Wot path/error helpers |
| [`tine_std`](tine_std/src/lib.rs) | T0 | The standard library and `Cx` capabilities (`cx.vc` Wot default, `cx.repo`, `cx.work`, ...); deterministic `HashMap`/`HashSet`; `json`, `regex`, `diff`, `path`, `csv`, `hash`; optional `sim` & replay hosts |
| [`tine_syntax`](tine_syntax/src/lib.rs) | T1 | Lossless, error-tolerant Rust 2024 parser (built on `ra_ap_syntax`) |
| [`tine_ifgen`](tine_ifgen/src/lib.rs) | T0 | Generates the checker's capability table, the Erlang dispatch table and the tool reference from `tine_std/src/cx.rs` |
| [`tine_check`](tine_check/src/lib.rs) | T1, T2, T7 | Subset lints (`T0001`–`T0016`), type inference, traits, monomorphization, the local borrow checker (`T0201`–`T0205`), library modules, purity analysis |
| [`tine_bc`](tine_bc/src/lib.rs) | T3 | Register bytecode (80 opcodes), compiler, binary format (`TBC1`), `blake3:` hashes |
| [`tine_vm`](tine_vm/src/lib.rs) | T3, T4, T7 | Non-recursive VM, metered heap, fuel and per-function profiles, opaque capabilities, suspend and resume |
| [`tine_snap`](tine_snap/src/lib.rs) | T5 | Snapshot format (V1, V2, V3 and migrations between them), checksums, HMAC helpers, JSONL replay logs |
| [`tine_oracle`](tine_oracle/src/lib.rs) | T3, T5, T6 | Differential testing against `rustc --edition 2024 -C overflow-checks=yes` |
| [`tine_host`](tine_host/src/lib.rs) | T4, T6, T7 | The `eh-tine` server: non-blocking Port multiplexing (`nouse_stdio`, JSON/ETF, `stop` preemption & `max_time_ms`), bounded `Arc<BcModule>` bytecode cache, confined local `repo`/`work`/`clock`/`rand`, CoW overlays, `cx.vc` grant narrowing and Wot error mapping, library modules, and opt-in compiled fast path (`wasmtime` via `wasm-fastpath`, 20-call shadow checks) |
| [`tine_bench`](tine_bench/src/lib.rs) | T1, T4, T6 | The 55-task benchmark (Tine VM, Tine under `rustc`, Node.js, Bash) |
| [`tine_cli`](tine_cli/src/main.rs) | T4–T7 | Slim shipping `tine` binary (`check`, `run`, `replay`, `snap`, `serve`) |
| [`tine_dev`](tine_dev/src/main.rs) | T0–T7 | Maintainer `tine-dev` CLI (`ifgen`, `oracle`, `bench`, `replay --oracle`) |
| [`fuzz`](fuzz/Cargo.toml) | T6 | `cargo-fuzz` targets for the parser, checker, bytecode, VM, snapshots and frames |

## Status

All milestones (T0–T7) are implemented. `tine_cli` is the sole `default-members` slim shipping binary (built on `tine_proto`, with `wasm-fastpath` opt-in via `--features wasm-fastpath` and `--fast-path` off by default). Wot (`cx.vc`) is the default capability profile (`CapProfile`), while local/Git repositories remain configurable (`--repo`, `--fixture`, `--profile local`, `grant.repo_dir`). `tine serve` supports Erlang `--nouse-stdio` (fds 3 & 4), optional ETF framing, zero-copy `RawPayload` VC transfers, a bounded LRU `Arc<BcModule>` bytecode cache across lean paused sessions, and non-blocking worker-pool Port multiplexing (`stop` cancellation and `max_time_ms`). When `--fast-path` is enabled with `wasm-fastpath`, pure helpers compile to `wasm32` in Wasmtime with fuel, memory and timeout limits and a private `0700` BLAKE3-verified cache (an opt-in native runner is available via `--fast-path-native`).

## Documentation

- [`docs/tine-spec-v1.md`](docs/tine-spec-v1.md): the frozen v1 specification, with the decisions on open questions.
- [`docs/wire-protocol.md`](docs/wire-protocol.md): concise `eh-tine` wire protocol reference (JSON/ETF framing, `--nouse-stdio`, `RawPayload`, `CapProfile`, and Wot error mapping).
- [`DECISIONS.md`](DECISIONS.md): the decision log.
- [`docs/bench-report.md`](docs/bench-report.md): benchmark results and fuel profiles.
- [`fixtures/README.md`](fixtures/README.md): the 55 benchmark tasks.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
