# Tine — Sandboxed Strict Subset of Rust for Agent Programs

Tine is a deterministic, capability-only, fuel-metered Rust subset compiler, register bytecode VM, snapshot/replay engine, and `eh-tine` host server built per `tine-language-plan.md` and Appendix A of `erlang-rust-agent-harness-plan.md`.

Every program accepted by Tine is valid Rust (Edition 2024, `overflow-checks = true`) that compiles with `rustc` against `tine_std` and produces identical `stdout`, `stderr`, host calls, and outcomes.

## Workspace Crates

| Crate | Milestone(s) | Responsibility |
| --- | --- | --- |
| [`tine_std`](tine_std/src/lib.rs) | T0 | Deterministic `HashMap`/`HashSet` (`siphash13-v1`), `Cx` capabilities (including `cx.vc` server-side Grove VC), generic `join_all`/`join_any` + `AgentHandle::into_future`, `json`, `regex`, `diff`, `path`, `csv`, `hash`, `SimHost`, `ReplayHost` (`#![forbid(unsafe_code)]`) |
| [`tine_syntax`](tine_syntax/src/lib.rs) | T1 | Lossless, error-recovering Edition 2024 parser encapsulating `ra_ap_syntax` (`async` blocks/closures, `move` blocks, structured `MacroArgs`) |
| [`tine_ifgen`](tine_ifgen/src/lib.rs) | T0 | Single-source generator reading `tine_std/src/cx.rs` -> [`generated_caps.rs`](tine_check/src/generated_caps.rs), [`eh_tine_dispatch.erl`](docs/generated/eh_tine_dispatch.erl), [`rust_tool_doc.md`](docs/generated/rust_tool_doc.md) |
| [`tine_check`](tine_check/src/lib.rs) | T1, T2, T7 | Subset linter (`T0001`–`T0016`), full primitive numeric suite, HM local type inference, `std::{fmt, iter, ops, error, future, rc, cell}`, monomorphization, NLL-style local borrow checker (`T0201`–`T0205`), `ModuleProvider`, purity analysis |
| [`tine_bc`](tine_bc/src/lib.rs) | T3 | 80-opcode register ISA, `CheckedProgram` compiler, deterministic `TBC1` binary codec, `blake3:` hashing (`#![forbid(unsafe_code)]`) |
| [`tine_vm`](tine_vm/src/lib.rs) | T3, T4, T7 | Non-recursive register VM, pre-checked `MeteredHeap` (`Rc`/`Weak`/`RefCell`/`Cell`/`Future`), deterministic fuel & per-fn profiler, opaque capabilities, deterministic `0..n` `join_all`/`join_any`, suspension/resume, T7 `PathTable` (`#![forbid(unsafe_code)]`) |
| [`tine_snap`](tine_snap/src/lib.rs) | T5 | Documented big-endian `TINE` V1/V2/V3 binary snapshots, `migrate_v1_to_v2` & `migrate_v2_to_v3`, BLAKE3 checksums, `hmac-sha256:` auth helpers, JSONL replay (`#![forbid(unsafe_code)]`) |
| [`tine_oracle`](tine_oracle/src/lib.rs) | T3, T5, T6 | Differential testing oracle comparing `tine_vm` vs `rustc --edition 2024 -C overflow-checks=yes` (`#![forbid(unsafe_code)]`) |
| [`tine_host`](tine_host/src/lib.rs) | T4, T6, T7 | §2.2 framed `eh-tine` server, symlink-confined local `repo`/`work`/`clock`/`rand`, content-addressed CoW overlays (`tine_host::overlay`: `OverlayFs`, `OverlayBlobStore`, `OverlayManifest`, `overlay_commit`), brain `host_call` forwarding with `cx.vc` double-check narrowing (`VcGrantConfig`), Grove error mapping & opt-in object-id replay, T7 `ModuleRegistry`, opt-in §4.5 Wasmtime/sandboxed fast path with private `0700` BLAKE3-verified cache + 20-call shadow verifier (`#![forbid(unsafe_code)]`) |
| [`tine_bench`](tine_bench/src/lib.rs) | T1, T4, T6 | 4-way benchmark suite across all 55 [`fixtures/`](fixtures/README.md) (Tine VM, Tine `rustc`, Node.js, Bash + `eh` stub) (`#![forbid(unsafe_code)]`) |
| [`tine_cli`](tine_cli/src/main.rs) | T4–T7 | `tine` CLI binary (`check`, `run` with `--overlay*` / opt-in `--fast-path*`, `replay`, `snap`, `serve` with `--blob-store` / opt-in `--fast-path*`, `ifgen`, `oracle`, `bench`) (`#![forbid(unsafe_code)]`) |
| [`fuzz`](fuzz/Cargo.toml) | T6 | Standalone `cargo-fuzz` package (`fuzz_parser`, `fuzz_checker`, `fuzz_bc`, `fuzz_vm`, `fuzz_snap`, `fuzz_frame`) |

## Quick Start

```bash
# Run the full test suite (unit, integration, 55-fixture VM/oracle/bench, hardening & CLI E2E)
cargo test --workspace

# Check lint cleanliness & fuzz package build
cargo clippy --workspace --all-targets -- -D warnings
cargo check --manifest-path fuzz/Cargo.toml
cargo clippy --manifest-path fuzz/Cargo.toml -- -D warnings

# Verify generated capability specs are in sync with tine_std/src/cx.rs
cargo run -p tine_cli -- ifgen --check

# Run a single Tine program against a fixture and record a replay log
cargo run -p tine_cli -- run fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit --record /tmp/sql_audit.jsonl

# Run with a content-addressed CoW overlay over cx.repo and emit an OverlayManifest
cargo run -p tine_cli -- run fixtures/task_01_sql_audit/solution.rs \
  --fixture fixtures/task_01_sql_audit --overlay --overlay-manifest /tmp/manifest.json

# Opt in to the compiled fast path (Wasmtime default, private 0700 cache)
cargo run -p tine_cli -- run fixtures/task_47_dp_edit_distance_matrix/solution.rs \
  --fixture fixtures/task_47_dp_edit_distance_matrix --fast-path

# Replay bit-for-bit and verify parity against rustc
cargo run -p tine_cli -- replay fixtures/task_01_sql_audit/solution.rs \
  --log /tmp/sql_audit.jsonl --oracle

# Run the 55-fixture benchmark suite
cargo run -p tine_cli -- bench --fixtures fixtures \
  --out docs/bench-report.md --json-out docs/bench-report.json
```

## Documentation & Reports

- [`docs/tine-spec-v1.md`](docs/tine-spec-v1.md) — Tine v1 specification with resolved §8 decisions and Part A/B extensions
- [`DECISIONS.md`](DECISIONS.md) — Full architectural, subset, protocol, and engineering decision log
- [`docs/bench-report.md`](docs/bench-report.md) — Benchmark & T7 fuel-profile report
- [`docs/generated/rust_tool_doc.md`](docs/generated/rust_tool_doc.md) — Generated `rust(code)` API reference
- [`docs/generated/eh_tine_dispatch.erl`](docs/generated/eh_tine_dispatch.erl) — Generated Erlang `eh-tine` routing table
- [`fixtures/README.md`](fixtures/README.md) — Catalog of benchmark fixtures & JS/Bash conventions

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
