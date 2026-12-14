# Tine Implementation Decisions Log

This document records every architectural, language-subset, wire-protocol, snapshot-format, and engineering decision made while implementing Tine (milestones T0–T7, `v0.2.0`, and `v0.3.0`) against `tine-language-plan.md` and the host protocol specification.

---

## 1. Open Questions (§8 of the Tine Language Plan)

### Q1 — Free I/O Functions (`tine_std::fs::read_to_string`) vs `cx` Capabilities Only
- **Decision:** **No free I/O functions.** Every effect and file access goes exclusively through `cx` capability handles (`cx.repo`, `cx.work`, etc.).
- **Rationale:** Appendix A.3 explicitly mandates *"There is no ambient authority: no free `fs`, `env`, `time`, `net` or `process` functions. Everything the program can touch arrives as a typed, attenuable handle on `cx`."* Where Appendix A and the Tine plan differ, Appendix A wins.
- **Enforcement:** `tine_check::lint` rejects `std::fs::*` and `tine_std::fs::*` with `T0005` and a `help:` suggestion naming `cx.repo.read_to_string(...)` / `cx.work.read_to_string(...)`. Across the historical 50-fixture T7 baseline (expanded to 55 benchmark fixtures in v0.3.0), 100% of solutions use `cx.repo` / `cx.work` cleanly.

### Q2 — Methods on `&self` Returning a Reference to a Field
- **Decision:** **Allow** `&self` (and `&mut self`) methods on structs and enums to return a reference (`&T`, `&str`, `&[T]`, or `Option<&T>`) rooted in `self` or a field of `self`, without user-written lifetime parameters.
- **Rationale:** Models routinely write Rust getters like `fn path(&self) -> &str { &self.path }` or `fn label(&self) -> &str { &self.summary }`. Local borrow checking in `tine_check::borrow` verifies that the returned reference expression is rooted in `self` (not a local variable) and ties the call-site borrow lifetime to the receiver borrow.
- **Rejected cases:** Returning references derived from local variables (`T0205`), returning references from free functions (`T0013`), and multi-reference disambiguation requiring explicit `'a` lifetimes (`T0002`).

### Q3 — `impl Trait` Returns for Private Iterator Helpers
- **Decision:** **Allow** `impl Iterator<Item = T>` in return position of private helper functions (`fn` without `pub`), while rejecting `impl Trait` in `pub` return types and non-`Iterator` return-position `impl Trait` (`T0012`).
- **Rationale:** Keeps public APIs and `async` entrypoints monomorphic while letting models factor private iterator pipelines without writing complex concrete iterator wrapper types. `tine_check` desugars/monomorphizes private `impl Iterator` returns directly to `CheckedTy::Iterator`.

### Q4 — Main Reference Baseline Language (`tine_bench`) *(Superseded in v0.3.0 — see §6)*
- **Decision:** **JavaScript** (executed via `node` with identical async `cx` capability bindings) as the primary reference baseline, alongside **Bash** (using a stateful `eh` CLI stub) as the Tier-1 comparison baseline.
- **Rationale:** JavaScript natively supports `async`/`await`, closures, regex, and structured JSON matching Tine's `cx` async capability model, and Node.js (`v26.8.1`) runs directly on the host without additional runtime setup.

### Q5 — T7 Compiled Fast Path (`§4.5`) *(Superseded in v0.3.0 — see §6)*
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

## 2. §7 Benchmark & Learning Findings (`docs/bench-report.md`, Historical 50-Task Baseline)

*(Historical T7/v0.1.0 benchmark snapshot; in v0.3.0 JS/Bash baselines are retired and `tine_bench` compares `tine_vm` vs `rustc` parity and latency across all 55 `fixtures/*/solution.rs` — see §6.)*

Measured across the historical 50-task T7/v0.1.0 baseline on `tine bench --fixtures fixtures` (expanded to 55 benchmark fixtures in v0.3.0):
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
- **`ra_ap_syntax = "=0.0.331"` *(upgraded to `=0.0.370` on `rustc 1.100.1` — see §4.8)*:** Originally pinned to the latest version compatible with `rustc 1.94.1` (newer `0.0.370` required Rust 1.98) and strictly encapsulated behind `tine_syntax::lower`. Structured macro arguments (`MacroArgs::{Exprs, Repeat, Matches, Format, Assert, AssertEq}`; `AssertMatches` added in §4.8) are parsed inside `tine_syntax` with byte-offset span remapping so `tine_check` has zero `ra_ap_syntax` dependency.
- **`tine_ifgen` Single Source of Truth:** Parses `tine_std/src/cx.rs` via `syn` to generate `tine_check/src/generated_caps.rs`, `docs/generated/eh_tine_dispatch.erl`, and `docs/generated/rust_tool_doc.md`; verified automatically via `tine ifgen --check`.
- **Diagnostics & Performance:** Compact `rustc`-style diagnostics (`error[T00xx]`) sorted deterministically by `(span.start, span.end, code)`. Checking runs in ~`3.5 ms` mean across the historical 50-fixture T7 baseline (debug build; expanded to 55 benchmark fixtures in v0.3.0), well under the `10 ms` target.

### 3.5 Bytecode, Non-Recursive VM & `Place` References (`tine_bc`, `tine_vm`)
- **Non-recursive execution:** Both function calls (`Vec<CallFrame>`) and iterator pipelines (`IterEvalState` / `IterFrame`) execute iteratively on heap-allocated VM frames with zero Rust call-stack recursion. Consumers (`for`, `fold`, `sum`, `count`, `any`, `all`, `find`, `position`, `min`, `max`, `min_by_key`, `max_by_key`, `collect`) lower to `tine_bc` bytecode loops over `Op::IterNext`, so closure calls inside iterator pipelines use standard VM frames with full fuel and recursion metering. `Vec::sort_by` and `sort_by_key` likewise use explicit iterative bottom-up merge-sort state machines (`SortByState` / `SortKeyState`).
- **Pre-allocation memory metering:** `MeteredHeap` validates `used_bytes + delta <= max_memory_bytes` before allocation, checking requested sizes on `"x".repeat(n)`, `vec![v; n]`, `with_capacity`, and parsing before invoking the Rust allocator.
- **`Place` references:** `&T` and `&mut T` are represented as serializable `Place { root: PlaceRoot::{Local, Heap, ...}, proj: Vec<Projection> }` values, supporting nested field/index mutations and Q2 `&self` field getters cleanly across VM execution and binary snapshots.

### 3.6 Binary Snapshot Format & Snapshot Auth (`tine_snap`)
- **Explicit Big-Endian Layout (`b"TINE"`):** Avoids `serde` format drift across upgrades. Embeds `VERSION_V1 = 1` / `VERSION_V2 = 2`, `BLAKE3` bytecode hash, `siphash13-v1` hasher id, V2 `PathTable`, limits, counters, `CapTable`, `MeteredHeap`, `CallFrame`s, pending host call, `stdout`/`stderr`, `FnFuelStats`, and a trailing 32-byte `BLAKE3` integrity checksum verified prior to decoding. All vector/string/map decoders validate lengths against remaining bytes and hard caps before `with_capacity`.
- **Migrations & Signing:** `migrate_v1_to_v2` upgrades dormant V1 snapshots to V2 (`PathTable::all_vm(fn_count)`). `tine_snap::auth::{sign_snapshot, verify_snapshot}` provides constant-time `hmac-sha256:<hex>` signing/verification matching the host protocol specification (§2.3 & Appendix A.5).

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
  - Double-check narrowing enforces handle constraints inside the VM (`VcTree::read_only`, relative confinement via `path::join`, protected `.wot/`/`.eh/`/`OWNERS`/`protected_paths` guards), `VcGrantConfig` (`repos`, `ro`, `rw`, `deny`, `attenuate`, `authorize`) in `HostServer` before emitting `host_call` frames, and brain/Wot ACL enforcement on forwarded calls.
  - `TineError` adds `Conflict`, `Rejected`, `TooLarge`, `Unavailable`, and `Other`, with `TineError::from_wot_code` and `HostServer` mapping all Wot server error codes while preserving Wot's message verbatim.
  - Opt-in object-id replay (`HostServerConfig::vc_replay_by_object_id`) stores verified BLAKE3 objects in `OverlayBlobStore`, compacts `vc.read` entries in `replay_log` to `{"object_id": "blake3:..."}`, and hydrates them via `hydrate_vc_replay_log` (failing with `TineError::NotFound` if purged).

---

## 4. Bug Fixes (A1–A4) & Language Extensions (B1–B5) with Snapshot V3

Implemented per `tine-feature-request.md` on `feat/tine-fixes-and-features`:

### 4.1 `#[derive(Display)]` Removal (A1) & Harmless Attributes (B3)
- **Decision:** Remove `Display` from `ALLOWED_DERIVES` in [`tine_check/src/lint.rs`](tine_check/src/lint.rs) (`T0009` now guides users to `impl fmt::Display for ...` or `#[derive(Debug)]`), and add an automated `rustc` oracle test (`allowed_derives_all_compile_under_rustc`) verifying every entry in `ALLOWED_DERIVES` compiles under Edition 2024 `rustc`.
- **Decision (B3):** Whitelist and ignore no-op single-file attributes (`#[inline]`, `#[inline(always|never)]`, `#[must_use]`, `#[cold]`, `#[doc = "..."]`, doc comments, `#[warn(...)]`, `#[expect(...)]`, `#[allow(...)]`, `#[non_exhaustive]`, `#[rustfmt::skip]`, `#[clippy::...]`) while keeping `#[deny]`, `#[forbid]`, `#[track_caller]`, `#[cfg]`, `#[test]`, `#[repr]`, `#[path]`, `#[no_mangle]`, `#[export_name]`, `#[link...]`, and attribute macros rejected with targeted guidance (`T0009`).

### 4.2 Prebuilt Oracle Linking & Fixture Repository Hygiene (A2, A4)
- **Decision (A2):** Stop inferring `<rlib_dir>/deps` in [`tine_oracle/src/prebuilt.rs`](tine_oracle/src/prebuilt.rs); collect every unique parent folder of `.rlib`/`.rmeta` `compiler-artifact` outputs emitted by `cargo build --message-format=json` and pass all of them via `-L dependency=<dir>`. Add a GitHub Actions matrix (`stable` and pinned `1.94.1`) in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) running workspace tests, clippy, fuzz checks, and `tine ifgen --check`.
- **Decision (A4):** Replace `**/target/` in `.gitignore` with root `/target/` and `/fuzz/target/` so `fixtures/task_28_config_diff_patch_verify/repo/target/` stays tracked cleanly in git.

### 4.3 Fast-Path Security Hardening & Wasmtime Default (A3) *(Superseded in v0.3.0 — see §6)*
- **Decision:** Set `FastPathConfig::default().enabled = false` (`--fast-path` opt-in on `tine run` / `tine serve`) and make `WasmFastPathRunner` (`wasm32-unknown-unknown` executed in Wasmtime with `fuel` + `memory` caps and guest panic message forwarding) the default runner, keeping `RustcFastPathRunner` behind `--fast-path-native` (bounded by OS resource limits / Seatbelt sandboxing and no-network compile guards).
- **Private Verified Cache:** Default the cache directory to per-user locations (`$XDG_CACHE_HOME/tine/fastpath`, `~/Library/Caches/tine/fastpath`, `%LOCALAPPDATA%\tine\fastpath`) created with mode `0700`, reject shared/group-or-world-writable/wrong-owner/symlinked dirs, record `blake3:` binary digests in an index file at build time, and verify hashes before execution—treating mismatches as uncached, rebuilding, and logging the incident.

### 4.4 Missing Number Types (B1) & Standard Traits (B2)
- **Decision (B1):** Support `i8`, `i16`, `u16`, `i128`, `u128`, `isize` (64-bit, matching 64-bit `rustc` oracle targets), and IEEE 754 single-precision `f32` across `tine_check`, `tine_bc`, `tine_vm` (truncating/rounding every `f32` operation in `f32` rather than `f64`, using Rust's shortest decimal formatting for `Display`/`Debug`, and exact `as` casts/saturating float-to-int conversions/overflow checks).
- **Decision (B2):** Add `std::fmt` (`Display`, `Debug`, `Formatter` padding/width/precision/fill/alignment/alternate flags, and non-recursive VM state machines for `debug_struct`/`debug_tuple`/`debug_list`/`debug_set`/`debug_map`), allow anonymous `Formatter<'_>` in `tine_check/src/lint.rs`, support `Iterator`/`IntoIterator`/`FromIterator`/`DoubleEndedIterator`/`ExactSizeIterator` and `std::iter::{once, repeat, empty, from_fn, successors}`, add `std::ops` operator traits + `Index`/`IndexMut`, and support `std::error::Error` with `?` conversion into `TineError` via `From`.

### 4.5 Single-Threaded Shared Ownership (`Rc`, `Weak`, `RefCell`, `Cell`) & Drop Safety (B4)
- **Decision:** Enable deterministic single-threaded `std::rc::{Rc, Weak}` and `std::cell::{RefCell, Cell}` on `MeteredHeap`, charging memory for every object while letting reference cycles fail cleanly at `max_memory_bytes`. Continue rejecting threads/`Arc`/`Mutex`/`RwLock`/`UnsafeCell`/atomics (`T0006`) and host-divergent address operations (`Rc::as_ptr` and `{:p}`, `T0006`/`T0004`).
- **Drop & Move-Clearing Fix (`tine_bc` & `tine_vm`):** `commit_bindings` and `commit_deferred_clears` now emit `Op::ClearMoved` for *all* non-`Copy` bindings (`!self.is_copy(&bind_ty)` rather than `ty_needs_drop`), preventing moved fields like `Result<String, TineError>` inside droppable tuples from remaining visible when the container drops. Simultaneously, `MeteredHeap::drop_value` uses an iterative worklist with container deduplication (`visited_containers` for `Value::Heap`) and avoids mutating passive containers (`Tuple`, `Vec`, `Result`, `Option`, `Struct`, `Enum`, `Box`, `Cell`, etc.) in place, modifying only refcounts, `RefGuard` borrows, and consumed `FutureState`.

### 4.6 Async Blocks, Async Closures & Deterministic `join_all`/`join_any` (B5)
- **Decision (`tine_std::cx` API & Determinism):** Implement `std::future::IntoFuture<Output = Result<Report>>` for `AgentHandle` and make `join_all`/`join_any` generic via disjoint `JoinAllItem` and `JoinAnyItem` traits (specialized separately for `AgentHandle` batch `"agents.join_all"`/`"agents.join_any"` RPCs to preserve 100% existing `task_37`/`task_44` compatibility, and blanket-implemented for `F: Future`). Both `tine_std` (`poll_fn` loop + `YieldOnce` after every actual `backend.call`, never before local validation errors) and `tine_vm` (`drive_active_join`) poll pending futures sequentially from index `0..n` on each round, guaranteeing bit-exact `HostCallLog` ordering under both the VM and `rustc`.
- **Decision (`tine_bc`, `tine_vm`, `tine_ifgen`):** Add 4 bytecode opcodes (`MakeFuture`, `MakeCapFuture`, `AwaitFuture`, `JoinFutures` — expanding the ISA to 80 opcodes in §4.6, and 81 opcodes (tags `0..=80`) with §5.1 `Op::IterNextJump`) with direct-`.await` peephole elision, `HeapObj::Future(FutureState)` with suspended frame slices, and `rebase_suspended_frames` (BFS-rebasing `PlaceRoot::Local`, `JoinSlot`, and nested `Future`s upon resume/restore). Extend [`tine_ifgen/src/parser.rs`](tine_ifgen/src/parser.rs) to traverse `Expr::Await`, `call_async`, and trait-impl host delegations for generic `join_all`/`join_any`.

### 4.7 Snapshot V3 Schema & Migrations (`tine_snap`)
- **Decision:** Bump `LATEST_VERSION` once to `VERSION_V3 = 3`, adding chained `migrate_v2_to_v3` alongside `migrate_v1_to_v2` so V1->V2->V3 and V2->V3 upgrades succeed cleanly with safe defaults (`active_fmt: None`, `active_join: None`), while strictly rejecting downgrades to V2 whenever V3-only values (B1 number tags, `FmtState`/`DebugBuilder`/`UserIter`/`DynError`, `RcBox`/`Weak`/`RefCell`/`RefGuard`/`Cell`, `HeapObj::Future`/`active_join`/`JoinSlot`/`JoinCapReply`) are present. Preserve `Rc`/`Weak`/`RefCell` sharing fidelity across snapshot/restore via `MeteredHeap` slot indices.

### 4.8 Rust 1.100.1 Upgrade, Dependency Updates & 1.95–1.100 Feature Parity
- **Edition & Toolchain Baseline:** Retain `edition = "2024"` in [`Cargo.toml`](Cargo.toml) (the latest released Rust edition) while bumping workspace MSRV from `1.94.1` to `rust-version = "1.100"` (targeting `rustc 1.100.1` / `clippy 0.1.100`), dropping the legacy `1.94.1` matrix leg in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (keeping `stable`), and upgrading `actions/checkout` from `@v4` to `@v7`.
- **Upgraded Dependencies:** Update `ra_ap_syntax` from `=0.0.331` to `=0.0.370`, `syn` from `2.0.119` to `3.0.10`, `wasmtime` from `47.0.4` to `51.0.1` ([`Cargo.toml`](Cargo.toml)), and `libfuzzer-sys` to `0.4.13` in [`fuzz/Cargo.lock`](fuzz/Cargo.lock); migrate parser/macro lowering in [`tine_syntax`](tine_syntax/src/lower.rs) and [`tine_ifgen`](tine_ifgen/src/parser.rs). Fix WASM import linking on Rust `1.96+` via `#[link(wasm_import_module = "env")]` on `tine_record_panic` and support Cargo `1.100` proc-macro artifact layout in `prebuilt.rs` and `fastpath.rs` *(the `wasmtime` and `fastpath.rs` items were subsequently retired in v0.3.0 — see §6)*.
- **Supported Deterministic Rust `1.95`–`1.100` Features:**
  - **First-class `!` (`1.100`):** Support uninhabited exhaustiveness (`Result<T, !>`, `Option<!>`, 0-arm `match`, omitted uninhabited variants), irrefutable `let Ok(x) = r;` / `let None = opt;`, and `Result<T, !>?` inside `!`-error functions while matching `rustc 1.100.1`'s `E0277` rejection when converting `!` into non-`!` error types.
  - **`if let` Match Guards & `&&`-Chained `let` Guards (`1.95`):** Support `if let` and `&&`-chained `let` guards across `match`, `if`, and `while` with LIFO cleanup on short-circuit failure and no bytecode snapshot version bump.
  - **`assert_matches!` (`1.95`):** Add `assert_matches!` (15th built-in macro) via `tine_std::prelude::*` and `[::]{std,core}::assert_matches!` with exact `rustc 1.100.1` panic formatting.
  - **`Box<[T; N]>` / `&Box<[T; N]>` Iteration (`1.99`):** Support `IntoIterator` on `Box<[T; N]>`, `&Box<[T; N]>`, and `&mut Box<[T; N]>` (plus `.flatten()` / `.flat_map()`) across `tine_check`, `tine_bc`, and `tine_vm`.
  - **Native `1.100.1` Panic Wording:** Align `from_str_radix` (`from_ascii_bytes_radix`) and UTF-8 slicing (`start`/`end byte index ... is not a char boundary`) directly in `tine_vm` and remove `1.94.1` normalization from `tine_oracle`.
- **Explicitly Rejected `1.95`–`1.100` Features:** Reject floating-point `f32`/`f64` `algebraic_{add,sub,mul,div,rem}` (`T0006` non-deterministic optimizations), `cfg_select!` and `debug_assert_matches!` (`T0008`), `#[unsafe(naked)]` (`T0009`), C-variadic `...` parameters (`T0014`), `std::alloc::Allocator` and `std::mem::size_of_val_raw` (`T0005`), and `if let` guards inside `assert_matches!`.

---

## 5. `v0.2.0` Hardening, GC, Wire Contracts & Ergonomics (`docs/v0.2.0-plan.md`)

Implemented across workspace version `0.2.0` (resolving `P1`–`P27` except dropped `P11`/`F8` rename and deferred `P26` CLI, and shipping `F1`–`F3`, `F5`–`F7`, `F10`–`F16` per locked decisions `A1`–`A5`; legacy host terminology purged without breaking wire/code compatibility):

### 5.1 VM Memory Metering, Ownership Hygiene & Watermark GC (`P14`)
- **Non-allocating loops (`tine_bc`, `tine_vm`):** `compile_for_int_range` lowers pure integer `Range`/`RangeInclusive` `for` loops directly to scalar loops (`0 B/iter`, preserving `0u8..=u8::MAX` `MAX` boundary semantics via `cur < end` step guards); `Op::IterNextJump` (tag `80`) delivers iterator items unboxed across `for`/consumers without allocating `HeapObj::Option`, reserving `Op::IterNext` for explicit `.next()`.
- **Ownership clearing & Snapshot V3 preservation:** Moved/dropped locals and overwritten/returned non-alias registers clear to `Value::Unit`, and container shrinks (`Vec`, `BTreeMap`, `HashMap`, `BTreeSet`, `HashSet`) run `drop_value`. Rather than freeing `HeapSlot`s inside `drop_value` (unsafe under `Op::Move` aliasing and `PlaceRoot::Heap`), reclamation runs in `tine_vm/src/gc.rs` via an exhaustive root/object visitor (`visit_*_ids`, preserving `Weak` shells and leaked `strong > 0` `RcBox` cycles) with runtime-only `HeapGcState` (`free_list`, `freed_mask`, deterministic `next_gc_bytes` watermark) so `MeteredHeap`'s serialized Snapshot V3 layout stays untouched. Near-full heaps scale GC fuel deterministically (`low_reclaim_streak`, up to `16x * scanned`) to fail cleanly on `LimitKind::Fuel`/`Memory` instead of spinning `O(N^2)`. `VmSnapshotData::from_vm` compacts already-freed slots only when `!free_list.is_empty()` and never runs GC during snapshotting.

### 5.2 Wire Protocol Hardening & Strict Pure-Rust Validators (`P12`, `P13`, `P19`, `F10`, `F14`, `A1`)
- **`done.result` & writer resilience (`A1`):** `VmOutcome::Finished` emits `"op": "done"` with `"result": {"ok": true}` on `Ok(())` or `"result": {"ok": false, "error": {"kind", "message"}}` (bounded UTF-8-safe to `<= 64 KiB`) on `Err(TineError)`; `VmOutcome::Panic` frames carry `peak_memory_bytes` and `replay_log`. The writer thread isolates per-frame `FrameTooLarge`/encoding errors without tearing down sibling Port sessions.
- **Shared pure-Rust validators (`tine_std::reply_schema`):** Validates all 61 wire endpoints (expanded from 53 in v0.2.0) identically in `tine_std::cx` (`tine_oracle`) and `tine_vm` (`VmError::BadReply`), eliminating all fail-open defaults (`VcRepo`/`VcAt`/`VcSubdir` `writable`, `Report.ok`, `JudgeAsk.answer`, `ExecRun.exit_code`, `JoinAll` null `report` fallback, and list element coercion). `HostServer::resume_session_once` validates raw `&frame.header["reply"]` (avoiding `Option<Value>` collapse of `"value": null`) *before* `record_external` and evicts failed sessions instead of re-queuing zombies into `SessionSlot::Idle`.
- **Framing recovery & reference client (`tine_proto`, `tine_ifgen`, `docs/examples/`) *(ETF & `serve_client.py` retired in v0.3.0 — see §6)*:** `FrameCodec::read_frame_partitioned` isolates post-`read_exact` decode failures (`InvalidJson`, `InvalidEtf`, `InvalidHeader`, `JsonNestingExceeded`, `ChunkTooLarge`) as recoverable `error` frames (`best-effort` depth-1 `id`/`session_id`) while treating pre-read stream errors/EOF/`FrameTooLarge` as fatal. `tine_ifgen` generates all 61 endpoint contracts (53 in v0.2.0) into `docs/wire-protocol.md` (`tine_dev ifgen --check`), and `docs/examples/serve_client.py` demonstrates the full `{packet, 4}` pause/`snapshot`/`restore`/`done.result` cycle.

### 5.3 Frontend Diagnostics, Idioms & Unification Parity Fixes (`P3`, `P4`, `P15`–`P18`, `P21`, `P22`, `F7`, `F12`, `F13`, `A2`)
- **`tine_check` parity & `TyVar` strictness (`P15`–`P18`):** Rejects `&T`/`&str` map & set keys cleanly (`"use owned String keys"`), turns surviving `InferTy::TyVar` into `T0105` with `JsonValue` help on JSON bindings, moves `(InferTy::TyVar, _)` above `(InferTy::Never, _)` in `TypeCtx::unify` (`Result<T, !>` / `Option<!>`), and forwards turbofish `explicit_targs` into `builtin_variant_expr` (`Ok::<T, E>`). Supports `&T`/`&mut T` binary/unary auto-deref, `String::from` fn values, narrow `.into()`, bare `.sort_unstable()` (redirecting `.sort_unstable_by*()` to `.sort_by*()` due to `rustc` `ipnsort` equal-key tie-breaking), `dyn Fn*` `T0109` hints, full wrong-arity call signatures, and closest-first `available methods` lists *(in v0.3.0, `.sort_unstable_by*()` and `Box<dyn Fn*>` are supported — see §6.2)*.
- **Noise reduction (`P3`, `P4`, `P21`, `P22`):** Deduplicates `T0110` per capability with CLI profile hints, suppresses follow-on `T0101` on `T0005` spans, fixes `''static` in `lint.rs`, humanizes `ra_ap_syntax` token names, and suppresses intra-statement / unclosed-delimiter parser cascades in `tine_syntax/src/lower.rs`.

### 5.4 Local/Git `cx.vc` Mounting, Determinism & Slim CLI (`F1`, `F3`, `F6`, `F11`, `F15`, `F16`, `P1`–`P10`, `P20`, `P23`–`P27`, `A3`–`A5`)
- **Proper `cx.vc` mounting (`sim`-gated `tine_std::vc_local`):** Supports both `--vc <name>=<dir>` (`PlainDirVc`) and `--vc <name>=git:<dir>` (`GitVcBackend` via read-only `git -C` subprocesses with `GIT_TERMINAL_PROMPT=0`, lazy `cat-file`/`ls-tree`/`log`/`blame`/`diff`, binary reads, executable bit `stat`, `subdir`, `protected_paths`, and non-destructive in-memory commit overlay). Kept zero `sim`/`tempfile`/`wasmtime`/`git` dependencies in `tine_host` and `tine_cli --no-default-features`.
- **Strict fixture schema (`F3`):** Added `#[serde(deny_unknown_fields)]` to `SimFixture`, `SimVcFixture`, `SimVcRepo`, and reply rules; `tine_cli` strips `"checker"` prior to strict `SimFixture` parsing and `discover_fixtures` requires `solution.rs` so `fixtures/task_vc_demo/` coexists cleanly with all 55 benchmark fixtures.
- **Fast-path & CLI hardening (`P20`, `P23`, `P25`, `P27`, `F15`) *(fast-path & `docs/examples/` notes superseded in v0.3.0 — see §6)*:** `FastPathManager::new` returns `Result<Self, String>` and fails fast when `wasm-fastpath` is absent without `--fast-path-native`, exposing `FastPathStats` for `tine run -v`. Added `--json`, `-v` `used / max` limits, `--max-depth`/`--max-output`/`--max-host-calls`, `--key-file`/`TINE_SNAP_KEY_HEX`, `--rand-seed`/`--clock-ms`/`--clock real` (requiring `--record` + monotonic `SystemTime::now()` clamp), and `ReplayLogHeader` (`tine_replay_header` + `tine replay --strict`). Release tarballs bundle binary, README, wire protocol, tool docs, `docs/examples/`, `fixtures/README.md`, `task_01_sql_audit/`, and `task_vc_demo/`.

---

## 6. v0.3.0 Decisions & Retirements

### 6.1 Archive Tag & Fast-Path / Baseline Retirement
- **Archive tag (`archive/v0.2.0-fastpath-and-baselines` on commit `5ba9f73`):** Before removing the v0.2.0 compiled fast path (`wasmtime`/`rustc`), the Python `serve` client (`docs/examples/serve_client.py`), and the JS/Bash benchmark baselines (`tine_bench/src/runners/{js.rs,js_runner.js,bash.rs,eh_stub.py}` and `fixtures/*/baseline.{js,sh}`), commit `5ba9f730d889878add91699f1700fc3139a868ef` (`5ba9f73`) was permanently tagged as `archive/v0.2.0-fastpath-and-baselines`.
- **Inspect or restore archived v0.2.0 artifacts:**
  ```bash
  # Inspect the annotated archive tag metadata and commit summary
  git tag -n99 archive/v0.2.0-fastpath-and-baselines
  git show --stat archive/v0.2.0-fastpath-and-baselines

  # Inspect or restore individual archived files
  git show archive/v0.2.0-fastpath-and-baselines:tine_host/src/fastpath.rs
  git show archive/v0.2.0-fastpath-and-baselines:tine_vm/src/fastpath.rs
  git show archive/v0.2.0-fastpath-and-baselines:docs/examples/serve_client.py
  git show archive/v0.2.0-fastpath-and-baselines:fixtures/task_01_sql_audit/baseline.js
  git show archive/v0.2.0-fastpath-and-baselines:fixtures/task_01_sql_audit/baseline.sh

  # Check out the full pre-retirement v0.2.0 tree into a separate worktree
  git worktree add ../tine-v0.2.0 archive/v0.2.0-fastpath-and-baselines
  ```
- **Rationale for pure interpreter-only runtime & VM-vs-`rustc` benchmarking:**
  - Removing `wasmtime`, native `rustc` helper compilation (`tine_host/src/fastpath.rs`), and `--fast-path*` flags keeps the shipped `tine` binary a single offline, deterministic, `#![forbid(unsafe_code)]` bytecode interpreter with zero JIT, Wasm runtime, or external compiler dependencies.
  - Pure value/JSON conversion helpers (`value_to_key`, `value_to_json`, `json_to_typed_value`, `std_json_to_heap`, `json_repr_to_std`) were extracted from the retired `tine_vm/src/fastpath.rs` into [`tine_vm/src/json_conv.rs`](tine_vm/src/json_conv.rs), while [`tine_vm/src/snapshot.rs`](tine_vm/src/snapshot.rs) and [`tine_snap/src/codec.rs`](tine_snap/src/codec.rs) keep `PathTable::all_vm(fn_count)` compatibility for V2/V3 snapshots.
  - Deleting `docs/examples/serve_client.py`, JS/Bash runners, and `fixtures/*/baseline.{js,sh}` leaves zero Python or JavaScript in the repository and focuses [`tine_bench`](tine_bench/src/report.rs) solely on Tine VM (`TineVm`) vs native `rustc` (`TineRustc`) bit-exact `stdout`/`work/` parity and execution latency (`VM Run` vs `Rustc Run`) comparisons across all 55 `fixtures/*/solution.rs`.

### 6.2 Language & VM Bugfixes, Fuel Metering, and Additions (Snapshot V3 Preserved)
- **Four latent bugfixes uncovered during the v0.3.0 audit:**
  1. **`DynTrait` drop leak ([`tine_bc/src/compile.rs`](tine_bc/src/compile.rs), [`tine_vm/src/heap.rs`](tine_vm/src/heap.rs)):** `ty_needs_drop_with_tables` now returns `true` for `CheckedTy::DynTrait(_)`, and `MeteredHeap::drop_value` / `clear_moved_slot` drop `HeapObj::DynTrait { box_hid, .. }` so captured `Rc`/`RefGuard` values decrement deterministically instead of leaking under `tine_vm::gc` (`strong > 0`).
  2. **`DynTrait` deep-clone + `Op::CallDyn` move-out ([`tine_vm/src/heap.rs`](tine_vm/src/heap.rs), [`tine_vm/src/vm.rs`](tine_vm/src/vm.rs)):** `MeteredHeap::deep_clone_value_gc` deep-clones `HeapObj::DynTrait`'s inner `box_hid` (`BuildDynTrait`), and `Op::CallDyn` clears `HeapObj::Box(inner)` to `Value::Unit` on `MethodReceiverKind::Value` (such as `FnOnce::call_once`).
  3. **Single-layer `.copied()` / `.cloned()` ([`tine_vm/src/vm.rs`](tine_vm/src/vm.rs)):** `IterFramePhase::{CopiedWait, ClonedWait}` now strips exactly one reference layer via `deref_read_val` rather than recursively peeling nested `&&T` / `&str` references.
  4. **Generic vtable `owner_args` ([`tine_check/src/mono.rs`](tine_check/src/mono.rs)):** `get_or_enqueue_vtable` preserves concrete `owner_args` (`matched_bindings` with `owner_args_for_checked` fallback) when monomorphizing trait methods on generic structs and enums.
- **Pre-charged built-in fuel ([`tine_vm/src/builtins.rs`](tine_vm/src/builtins.rs), [`tine_vm/src/vm.rs`](tine_vm/src/vm.rs)):** `estimate_builtin_fuel` and `estimate_method_fuel` charge deterministic fuel proportional to input length/size *before* invoking native `tine_std` operations (JSON parse/encode, regex compilation/matching, sorting/dedup, diff/patch, SHA-256/BLAKE3, CSV, strings/collections), matching pre-allocation `ensure_memory_for`.
- **Set algebra (`union`, `intersection`, `difference`, `symmetric_difference`):** Added all four methods to `tine_std::collections::HashSet<T>` (and `BTreeSet<T>`), keeping `HashSet::intersection` smaller-set-first tie-breaking (`self` on equal length) identical between `tine_std` and `tine_vm`, tracking dual `&self`/`&other` borrows (`tine_check/src/borrow.rs`) with `double_ended: false` (`tine_check/src/infer.rs`), and lowering onto existing Snapshot V3 `IterNode` variants (`SetIter`, `Chain`, `VecIntoIter`).
- **`sort_unstable_by` and `sort_unstable_by_key`:** Enabled alongside `.sort_unstable()` and lowered onto Tine's deterministic iterative merge sort (`SortByState` / `SortKeyState`) for exact `rustc` parity.
- **`Box<dyn Fn>`, `Box<dyn FnMut>`, and `Box<dyn FnOnce>`:** Enabled in `tine_check` with `Box::new(|x| ...)` expected-type parameter inference, `'static` capture enforcement, no capturing-closure-to-`InferTy::FnPtr` unification, `Fn -> FnMut -> FnOnce` upcasting, and per-closure trampoline functions compiled over existing Snapshot V3 `HeapObj::DynTrait` + `Op::CallDyn` (`VERSION_V3 = 3` preserved with no snapshot format bump).

### 6.3 Capability & Host Protocol Updates
- **Updated `cx.judge`, `cx.exec`, and `cx.transcript` ([`tine_std/src/cx.rs`](tine_std/src/cx.rs), [`tine_std/src/reply_schema.rs`](tine_std/src/reply_schema.rs), [`tine_std/src/host.rs`](tine_std/src/host.rs)):**
  - `cx.judge`: `ask`, `judge` (alias), `noul`, `choice`, and `score` accept `{ input, questions: [JudgeQuestion], opts? }` and return `JudgeResponse` (`answers` map of `JudgeAnswer`, `calibrated`, `backend`, `cached`, `latency_ms`, `metadata?`); `check_command` accepts `{ command }` and returns `CommandCheckResult` (`decision`, `allowed`, `fast_path`, `cached`, `fail_closed?`, `latency_us`, `reason?`, `metadata?`).
  - `cx.exec`: `run`, `bash` (alias), and `exec` (alias) accept `{ command, opts?: ExecOpts { cwd?, timeout_ms?, env? } }` and return `ExecResult` (`job_id`, `status`, `duration_ms`, `output`, `lines`, `truncated`, `out_file?`, `files_changed`).
  - `cx.transcript`: `read` returns `Vec<TranscriptTurn>`; `propose_edits` accepts `{ arg: Vec<TranscriptTurn> }` and returns `TranscriptProposeResult { status, sha256 }`; `stats` returns `TranscriptStats { invalidated_tokens, preserved_prefix_tokens, estimated_recache_microusd, stats, formatted }`.
- **Local `FsGrantConfig` (`ro`/`rw`/`deny`) & unknown grant key tolerance ([`tine_proto/src/protocol.rs`](tine_proto/src/protocol.rs), [`tine_host/src/local_caps.rs`](tine_host/src/local_caps.rs)):** Added `GrantConfig.fs: Option<FsGrantConfig>` (`{ ro, rw, deny }`), compiled into `CompiledFsGrant` and enforced monotonically across `LocalCaps`, `cx.repo`, `cx.work` (including `OverlayFs`), `subdir`/`file`/`read_only` narrowing, and `agents.spawn` (`authorize_spawn_grants`). `GrantConfig`, `FsGrantConfig`, `VcGrantConfig`, and `OverlayGrantConfig` ignore unknown host metadata keys for forward compatibility.
- **Canonical RFC 8949 CBOR (`vsn: 2`) + JSON (`vsn: 1`) replacing ETF ([`tine_proto/src/cbor.rs`](tine_proto/src/cbor.rs), [`tine_proto/src/frame.rs`](tine_proto/src/frame.rs)):** Replaced `tine_proto/src/etf.rs` with a pure safe-Rust RFC 8949 §4.2 deterministic CBOR codec (`encode_cbor`, `decode_cbor`, `check_cbor_depth`) enforcing shortest-length integers, shortest finite IEEE 754 floats, canonical length-first bytewise sorted UTF-8 map keys, iterative depth pre-scan (`<= 64`), and frame bounds pre-checks (`<= 4 MiB`), sniffing `{` vs CBOR map (`0xa0..=0xbf`) on `hello`/`ping`.
- **Server operations & recoverable limit snapshots ([`tine_host/src/server.rs`](tine_host/src/server.rs)):** Added `ping`->`pong`, `start_session` (alongside `start`), `stop_session` (alongside `stop`), `call_id` on `host_call`, `resume` accepting `{ call_id?, ok, result | error }` (alongside legacy `reply`), and canonical limit names (`fuel_exhausted`, `mem_exhausted`, `timeout`). Sessions hitting `LimitKind::Fuel` or `LimitKind::Memory` emit `op: "limit"` with `"recoverable": true` and remain idle/snapshottable so the host can `snapshot` and `restore` with raised limits (`Vm::resume_after_limit`).

### 6.4 Diagnostics, CLI & Packaging
- **Structured diagnostics & tightened lint prose ([`tine_check/src/lint.rs`](tine_check/src/lint.rs), [`tine_proto/src/protocol.rs`](tine_proto/src/protocol.rs), [`tine_cli/src/lib.rs`](tine_cli/src/lib.rs)):** `CheckDiagnostic` (`tine check --json` and `checked.errors`) emits `{ severity, code, message, span: { start, end, start_line, start_col, end_line, end_col }, line, col, snippet, help, suggestion }`, paired with tightened prose guidance in `lint.rs` for `std::collections`, `std::fs`, `tine_std::fs`, `serde`/`serde_json`, `anyhow`, and `thiserror`.
- **CLI alignment & pause/resume (`tine_cli`, `tine_dev`):**
  - `tine run --json` emits `{ ok, stdout, stderr, error?: { kind, limit_kind?, message, hint? }, fuel_used, fuel_limit, peak_memory_bytes, bytecode_hash }` (plus `paused`, `snapshot_path`, `paused_at` on pause).
  - Canonical flags `--seed` (alias `--rand-seed`), `--fuel-limit` (alias `--fuel`), `--mem-bytes` (alias `--mem`), `--timeout-ms`, `--pause-at <CAP.METHOD[:N]>` + `--snapshot-out <SNAP_FILE>` (exiting with status `3`), and `tine resume <FILE> <SNAP_FILE>` (`sim`-gated `<SNAP_FILE>.host.json` sidecar + persistent blob store, keeping `--no-default-features` free of `sim`/`tempfile`).
  - Added `tine-dev fixture validate <PATH>` (`--check-source`, `--json`) in [`tine_dev/src/lib.rs`](tine_dev/src/lib.rs) unifying `FixtureJsonEnvelope` (`SimFixture` + `StrictCheckerSpec`).
- **Release installer & secret-gated macOS signing ([`scripts/install.sh`](scripts/install.sh), [`.github/workflows/release.yml`](.github/workflows/release.yml)):** Added fail-closed `scripts/install.sh` (verifies `SHA256SUMS.txt` before installing `tine` to `~/.local/bin`) and optional secret-gated macOS `codesign --force --options runtime --timestamp` + `xcrun notarytool submit --wait` + `codesign --verify --strict` (without `xcrun stapler`), adjusting release notes dynamically when signed.

### 6.5 Explicitly Deferred Items
- **Borrowed `&str` / `&T` map & set key storage:** `HashMap`/`BTreeMap`/`HashSet`/`BTreeSet` continue requiring owned keys (such as `String`), while `&str` lookups on `String`-keyed collections already work via `Borrow<str>`.
- **Brittle AST byte-span auto-patchers:** Deferred in favor of tightened prose `help` / `suggestion` guidance inside `tine_check/src/lint.rs` and structured `CheckDiagnostic` spans.
- **Homebrew tap automation:** Deferred beyond `scripts/install.sh` and GitHub Releases tarballs.
