# Tine Implementation Decisions Log

This document records every architectural, language-subset, wire-protocol, snapshot-format, and engineering decision made while implementing Tine (milestones T0–T7) against `tine-language-plan.md` and Appendix A of `erlang-rust-agent-harness-plan.md`.

---

## 1. Open Questions (§8 of the Tine Language Plan)

### Q1 — Free I/O Functions (`tine_std::fs::read_to_string`) vs `cx` Capabilities Only
- **Decision:** **No free I/O functions.** Every effect and file access goes exclusively through `cx` capability handles (`cx.repo`, `cx.work`, etc.).
- **Rationale:** Appendix A.3 explicitly mandates *"There is no ambient authority: no free `fs`, `env`, `time`, `net` or `process` functions. Everything the program can touch arrives as a typed, attenuable handle on `cx`."* Where Appendix A and the Tine plan differ, Appendix A wins.
- **Enforcement:** `tine_check::lint` rejects `std::fs::*` and `tine_std::fs::*` with `T0005` and a `help:` suggestion naming `cx.repo.read_to_string(...)` / `cx.work.read_to_string(...)`. Across all 50 benchmark fixtures, 100% of solutions use `cx.repo` / `cx.work` cleanly.

### Q2 — Methods on `&self` Returning a Reference to a Field
- **Decision:** **Allow** `&self` (and `&mut self`) methods on structs and enums to return a reference (`&T`, `&str`, `&[T]`, or `Option<&T>`) rooted in `self` or a field of `self`, without user-written lifetime parameters.
- **Rationale:** Models routinely write Rust getters like `fn path(&self) -> &str { &self.path }` or `fn label(&self) -> &str { &self.summary }`. Local borrow checking in `tine_check::borrow` verifies that the returned reference expression is rooted in `self` (not a local variable) and ties the call-site borrow lifetime to the receiver borrow.
- **Rejected cases:** Returning references derived from local variables (`T0205`), returning references from free functions (`T0013`), and multi-reference disambiguation requiring explicit `'a` lifetimes (`T0002`).

### Q3 — `impl Trait` Returns for Private Iterator Helpers
- **Decision:** **Allow** `impl Iterator<Item = T>` in return position of private helper functions (`fn` without `pub`), while rejecting `impl Trait` in `pub` return types and non-`Iterator` return-position `impl Trait` (`T0012`).
- **Rationale:** Keeps public APIs and `async` entrypoints monomorphic while letting models factor private iterator pipelines without writing complex concrete iterator wrapper types. `tine_check` desugars/monomorphizes private `impl Iterator` returns directly to `CheckedTy::Iterator`.

### Q4 — Main Reference Baseline Language (`tine_bench`)
- **Decision:** **JavaScript** (executed via `node` with identical async `cx` capability bindings) as the primary reference baseline, alongside **Bash** (using a stateful `eh` CLI stub) as the Tier-1 comparison baseline.
- **Rationale:** JavaScript natively supports `async`/`await`, closures, regex, and structured JSON matching Tine's `cx` async capability model, and Node.js (`v26.8.1`) runs directly on the host without additional runtime setup.

### Q5 — T7 Compiled Fast Path (`§4.5`)
- **Decision:** Implement the complete T7 fast-path pipeline and keep it active for pure-compute helpers:
  1. **Static purity analysis** (`tine_check::mono`): computes transitive `is_pure_fastpath_eligible` per `BcFunction` (no `.await`, no `cx` capability handles, no `print!`/`println!`/`eprint!`/`eprintln!`, owned JSON-serializable parameters and return value).
  2. **Per-function fuel profiling** (`tine_vm::FnFuelStats`): tracks calls, cumulative fuel, and `max_single_call_fuel`.
  3. **Candidate thresholds** (`tine_host::fastpath`): promotes functions crossing `min_call_fuel = 10_000_000` or `min_run_share = 0.50` (configurable).
  4. **Content-addressed cache**: keyed by `BLAKE3(fn_source + sorted_callees_source + tine_std_version + rustc_version)`.
  5. **Frozen `PathTable`**: constructed at `start` from cache readiness and embedded in V2 snapshots (`tine_snap`) so replay and cross-machine fuel remain bit-exact.
  6. **20-call shadow verification** (`ShadowVerifier`): the first 20 calls of any newly compiled module run in BOTH the compiled helper and `tine_vm`; any mismatch permanently blacklists the cache key (`blacklist.json`) and emits a structured `BugReport` JSON artifact.
  7. **Toolchain adaptation (`CompiledHelperRunner`)**: `wasm32-unknown-unknown` and `wasmtime` are not installed on this host (`rustup target list --installed` is `aarch64-apple-darwin` only). Therefore, `tine_host::fastpath` executes compiled pure helpers via `RustcFastPathRunner` (compiling with `rustc --edition 2024 -C overflow-checks=yes -O` against prebuilt `tine_std` behind a `CompiledHelperRunner` trait) while preserving `--no-default-features` `wasm32` readiness in `tine_std` and providing a `wasm-fastpath` feature gate (`WasmFastPathRunner`) for Wasmtime deployments.
- **Observed Measurement Evidence (`docs/bench-report.md` across all 50 fixtures):**
  - Across the 50 fixtures (`44` coordination/audit/triage/summarize + `6` `pure_compute` tasks = `12%` of the suite), all `6/6` `pure_compute` tasks (`45`–`50`) crossed the `>= 50%` pure fuel share threshold (`62.7%` to `100.0%`, category mean `91.5%`).
  - `task_47_dp_edit_distance_matrix` consumed `21,007,795` VM fuel (`21,006,746` pure = `100.0%`), taking `5.91s` in the unoptimized debug VM vs `151ms` in compiled `rustc`.
  - These measurements confirm the §4.5 criterion (`>10%` of tasks spending most wall time in pure functions), validating building and shipping the fast path in T7.

---

## 2. §7 Benchmark & Learning Findings (`docs/bench-report.md`)

Measured across all 50 fixtures on `tine bench --fixtures fixtures`:
- **Pass rates:** Tine VM `50/50 (100.0%)`, Tine `rustc` `50/50 (100.0%)`, JS (Node) `50/50 (100.0%)`, Bash (`eh`) `50/50 (100.0%)`, with **50/50 byte-for-byte `stdout` and `work` file parity**.
- **First-try `tine_check` success:** `100.0%` (target `>= 85.0%`), mean check latency `3,454.1 us` (`3.45 ms`), p95 `5,580 us` (`5.58 ms`, under the `10 ms` 200-line target). Bytecode compile mean: `93.0 us`.
- **Token counts:** Mean tokens `582.9` (Tine) vs `376.6` (JS) and `613.2` (Bash): **`0.951x` vs Bash (`<= 1.0x` target met)** and **`1.548x` vs JS** (due to explicit Rust types, `use tine_std::prelude::*;`, and `pub async fn run(cx: Cx) -> Result<()>`).

---

## 3. Architecture & Engineering Decisions

### 3.1 Pure Safe-Rust Workspace (`#![forbid(unsafe_code)]`)
- **Decision:** Enforce `#![forbid(unsafe_code)]` across `tine_std`, `tine_bc`, `tine_vm`, `tine_snap`, `tine_oracle`, `tine_host`, `tine_bench`, and `tine_cli`.
- **Detail (`tine_std::host::block_on`):** Rather than constructing a `RawWaker` with `unsafe { Waker::from_raw(...) }`, `block_on` implements `std::task::Wake` on a `NoopWake` unit struct wrapped in `Arc` (`Waker::from(Arc::new(NoopWake))`), keeping `tine_std` 100% safe Rust.

### 3.2 Deterministic `HashMap` / `HashSet` (`tine_std::collections` & `tine_vm`)
- **Decision:** Implement custom safe-Rust `HashMap<K, V>` and `HashSet<T>` backed by a dense `entries: Vec<Entry<K, V>>` and open-addressing `buckets: Vec<Bucket>` using `FixedHasher` (SipHash-1-3 with fixed keys `k0 = 0x7469_6e65_5f73_7464`, `k1 = 0x7631_5f66_6978_6564`, `HASHER_ID = "siphash13-v1"`). On `remove`, `entries.swap_remove` updates the moved item's bucket index and marks the vacated bucket as `Tombstone`.
- **Rationale:** `std::collections::HashMap` wraps `hashbrown`, whose SIMD probing group width varies by target (`x86_64` SSE2 vs `aarch64` NEON vs `wasm32` scalar). Using the identical pure-Rust table structure in `tine_std` and `tine_vm` guarantees bit-exact iteration order across macOS ARM64, Linux x86_64, Wasm32, `tine_vm`, and `tine_oracle`.

### 3.3 `Cx` Host-Call Parity (`tine_std::cx` & `tine_vm`)
- **`join_all(vec![])` / `join_any(vec![])`:** Because `join_all` and `join_any` are free functions taking only `Vec<AgentHandle>` (which carries the private backend handle), an empty vector cannot dispatch a host call in `tine_std`. Both `tine_std::cx` and `tine_vm` short-circuit identically (`join_all(vec![])` -> `Ok(vec![])`, `join_any(vec![])` -> `Err(InvalidInput)`), producing identical host-call logs.
- **`Rand::shuffle(&mut [T])`:** Implemented as deterministic Fisher-Yates calling `rand.range(0, (i + 1) as u64)` in both `tine_std::cx` and `tine_vm`'s state machine so `ReplayHost` sees uniform `(rand, range)` records with zero generic type-erasure across JSON.
- **Derive-free JSON (`TineJson`):** `tine_std::json` provides `TineJson` implementations for primitives, `String`, `Option<T>`, `Vec<T>`, `BTreeMap`, `HashMap`, 2/3-tuples, and `Value`; `tine_vm` additionally uses `BcStructDesc`/`BcEnumDesc` metadata in `tine_bc` to serialize/deserialize user structs and enums without `#[derive(Serialize)]`.

### 3.4 Front-End & Parser Encapsulation (`tine_syntax`, `tine_ifgen`, `tine_check`)
- **`ra_ap_syntax = "=0.0.331"`:** Pinned to the latest version compatible with `rustc 1.94.1` (newer `0.0.370` requires Rust 1.98) and strictly encapsulated behind `tine_syntax::lower`. Structured macro arguments (`MacroArgs::{Exprs, Repeat, Matches, Format, Assert, AssertEq}`) are parsed inside `tine_syntax` with byte-offset span remapping so `tine_check` has zero `ra_ap_syntax` dependency.
- **`tine_ifgen` Single Source of Truth:** Parses `tine_std/src/cx.rs` via `syn` to generate `tine_check/src/generated_caps.rs`, `docs/generated/eh_tine_dispatch.erl`, and `docs/generated/rust_tool_doc.md`; verified automatically via `tine ifgen --check`.
- **Diagnostics & Performance:** Compact `rustc`-style diagnostics (`error[T00xx]`) sorted deterministically by `(span.start, span.end, code)`. Checking runs in ~`3.5 ms` mean across the 50 fixtures (debug build), well under the `10 ms` target.

### 3.5 Bytecode, Non-Recursive VM & `Place` References (`tine_bc`, `tine_vm`)
- **Non-recursive execution:** Both function calls (`Vec<CallFrame>`) and iterator pipelines (`IterEvalState` / `IterFrame`) execute iteratively on heap-allocated VM frames with zero Rust call-stack recursion. Consumers (`for`, `fold`, `sum`, `count`, `any`, `all`, `find`, `position`, `min`, `max`, `min_by_key`, `max_by_key`, `collect`) lower to `tine_bc` bytecode loops over `Op::IterNext`, so closure calls inside iterator pipelines use standard VM frames with full fuel and recursion metering. `Vec::sort_by` and `sort_by_key` likewise use explicit iterative bottom-up merge-sort state machines (`SortByState` / `SortKeyState`).
- **Pre-allocation memory metering:** `MeteredHeap` validates `used_bytes + delta <= max_memory_bytes` before allocation, checking requested sizes on `"x".repeat(n)`, `vec![v; n]`, `with_capacity`, and parsing before invoking the Rust allocator.
- **`Place` references:** `&T` and `&mut T` are represented as serializable `Place { root: PlaceRoot::{Local, Heap, ...}, proj: Vec<Projection> }` values, supporting nested field/index mutations and Q2 `&self` field getters cleanly across VM execution and binary snapshots.

### 3.6 Binary Snapshot Format & Harness Auth (`tine_snap`)
- **Explicit Big-Endian Layout (`b"TINE"`):** Avoids `serde` format drift across upgrades. Embeds `VERSION_V1 = 1` / `VERSION_V2 = 2`, `BLAKE3` bytecode hash, `siphash13-v1` hasher id, V2 `PathTable`, limits, counters, `CapTable`, `MeteredHeap`, `CallFrame`s, pending host call, `stdout`/`stderr`, `FnFuelStats`, and a trailing 32-byte `BLAKE3` integrity checksum verified prior to decoding. All vector/string/map decoders validate lengths against remaining bytes and hard caps before `with_capacity`.
- **Migrations & Signing:** `migrate_v1_to_v2` upgrades dormant V1 snapshots to V2 (`PathTable::all_vm(fn_count)`). `tine_snap::auth::{sign_snapshot, verify_snapshot}` provides constant-time `hmac-sha256:<hex>` signing/verification matching harness §2.3 & Appendix A.5.

### 3.7 Wire Protocol & Local Sandbox Confinement (`tine_host`)
- **§2.2 Framing:** Exact `<<FrameLen:32/big, JsonLen:32/big, JsonHeader, RawPayload>>` where `FrameLen = 4 + JsonLen + RawPayload.len()`. Both `max_frame_bytes` (default 4 MiB control / 1 MiB chunks) and iterative `max_json_depth` (default 64, ignoring `{`/`[` inside JSON strings) are enforced on raw bytes before `serde_json::from_slice`.
- **Appendix A.4 Capability Routing:** `cx.repo`, `cx.work`, `cx.clock`, and `cx.rand` execute locally in `tine_host::local_caps` with path-component & canonicalized-ancestor checks rejecting `..`, absolute paths, NUL bytes, live symlinks, dangling symlinks, and prefix traps; `cx.agents`, `cx.judge`, `cx.exec`, and `cx.transcript` forward to the brain as `host_call` frames. Sessions hitting any `limit` are discarded immediately.

### 3.8 Differential Oracle (`tine_oracle`)
- **Prebuilt `tine_std` Linking & Live `SimHost` Bridge:** Builds `tine_std` (`--features test-host`) once per process via `OnceLock`, then compiles candidate programs with `rustc --edition 2024 -C overflow-checks=yes` against `libtine_std.rlib`. Uses a custom panic hook + `catch_unwind` writing structured `result.json` cleanly without polluting guest `stderr`, and enforces strict 1:1 host-call log matching and exhaustion (`StrictReplayHost`).

### 3.9 Rust 2024 Reserved Keywords & Dependency Pinning
- **`gen` keyword:** Avoided everywhere (`tine_ifgen`, `generate`, etc.); `tine_syntax` preserves `is_gen_fn` / `is_gen_block` solely to reject Edition 2024 generator syntax cleanly.
- **Standalone `fuzz/` Package:** Excluded from root `Cargo.toml` (`exclude = ["fuzz"]`) because `cargo-fuzz` targets use `libfuzzer-sys` and `#[no_main]` entrypoints, while still verified cleanly via `cargo check --manifest-path fuzz/Cargo.toml` and `cargo clippy`.

### 3.10 Content-Addressed CoW Overlay (`tine_host::overlay`)
- **Decision:** Keep `tine_snap` (`VERSION_V2`) strictly pure VM state and `cx.repo` strictly read-only; implement CoW overlays (`OverlayFs`) in `tine_host::overlay` wrapping `cx.work` (`repo_dir`, `work_dir`, or explicit `base_dir`) and spilling dirty file payloads into a content-addressed `OverlayBlobStore` (`MemoryBlobStore` or sharded on-disk `FsBlobStore` keyed by `blake3:<64-hex>`), while emitting a compact host-side `OverlayManifest` (`{ version: 1, base_tree_hash, total_bytes, entries }`) alongside `snapshot` and `done` frame headers and an explicit `overlay_commit` host op.
- **Rationale:** Avoids bloating `tine_snap` blobs or hitting `max_frame_bytes` across dormant pauses, preserves cross-machine pause/resume via shared `FsBlobStore` + `base_tree_hash` base-drift detection (`overlay_base_drift` / `overlay_blob_missing`), deduplicates identical writes across a swarm, enforces `max_bytes` / `max_entries` quotas before writing blobs, and maintains full symlink/path confinement (`resolve_confined` + `verify_path_chain`). Opting out of drift checking is explicit via `OverlayGrantConfig::verify_base_hash = false`.

### 3.11 Server-Side Version Control Capability (`cx.vc`)
- **Decision:** Add `cx.vc: Vc` as a first-class, server-routed capability (`CapRouting::Brain`) with multi-hop handle refinement (`Vc::repo` -> `VcRepo::at` -> `VcTree::{subdir, read_only}`), keeping local `cx.repo` unchanged and strictly local.
- **Details:**
  - `tine_std::cx` introduces `Vc`, `VcRepo`, `VcTree`, `Grant::Vc`, and all Phase 1 + Phase 2 methods (`read`, `list`, `stat`, `diff`, `search`, `log`, `blame`, `findings`, `status`, `commit`, `check`, `submit`). Listing and stat types on `cx.vc` are named `VcDirEntry` and `VcMetadata` so existing local `DirEntry` / `Metadata` signatures on `cx.repo` / `cx.work` remain 100% backwards-compatible.
  - `tine_ifgen` computes transitive reachability from `Cx` capability fields to reachable handle structs so all 15 `vc` host methods inherit `CapRouting::Brain` into `docs/generated/eh_tine_dispatch.erl` automatically.
  - Double-check narrowing enforces handle constraints inside the VM (`VcTree::read_only`, relative confinement via `path::join`, protected `.grove/`/`.eh/`/`OWNERS`/`protected_paths` guards), `VcGrantConfig` (`repos`, `ro`, `rw`, `deny`, `attenuate`, `authorize`) in `HostServer` before emitting `host_call` frames, and brain/Grove ACL enforcement on forwarded calls.
  - `TineError` adds `Conflict`, `Rejected`, `TooLarge`, `Unavailable`, and `Other`, with `TineError::from_grove_code` and `HostServer` mapping all Grove server error codes while preserving Grove's message verbatim.
  - Opt-in object-id replay (`HostServerConfig::vc_replay_by_object_id`) stores verified BLAKE3 objects in `OverlayBlobStore`, compacts `vc.read` entries in `replay_log` to `{"object_id": "blake3:..."}`, and hydrates them via `hydrate_vc_replay_log` (failing with `TineError::NotFound` if purged).
