# Tine Language Specification — Version 1 (Frozen)

**Status:** Frozen v1 (Milestones T0–T7 implemented and verified).
**Companion Contract:** Appendix A and §§2.2–2.3 of `erlang-rust-agent-harness-plan.md`.

## 1. Core Invariant

Every program accepted by `tine_check` is valid Rust (Edition 2024, `overflow-checks = true`) compiling against `tine_std` with identical `stdout`, `stderr`, host-call sequence, and final outcome (`Ok`, `Err(TineError)`, or structured panic).

## 2. Subset Summary

### 2.1 Supported Types & Control Flow
- **Primitives:** `bool`, `char`, `i32`, `i64`, `u8`, `u32`, `u64`, `usize`, `f64`, `()`, with Rust `as` casts and overflow-checked integer arithmetic.
- **Library types (`tine_std::prelude::*`):** `String`, `&str`, `Vec<T>`, `&[T]`, `[T; N]`, `Option<T>`, `Result<T, E>`, `Box<T>`, `BTreeMap<K, V>`, `BTreeSet<T>`, deterministic `HashMap<K, V>` & `HashSet<T>` (`siphash13-v1`), `JsonValue`, `TineJson`, `Regex`, `Match`, `Captures`, `TineError`, and capability handles (`Cx`, `Dir`, `FileCap`, `Agents`, `AgentHandle`, `Task`, `Report`, `Grant`, `Judge`, `Verdicts`, `Verdict`, `Exec`, `ExecResult`, `Transcript`, `Clock`, `Rand`, `Metadata`, `DirEntry`, `Vc`, `VcRepo`, `VcTree`, `VcDirEntry`, `VcMetadata`, `SearchHit`, `LogEntry`, `BlameLine`, `Diagnostic`, `VcEdit`, `CommitReq`, `RevisionRef`, `CheckRun`, `SubmitStatus`, `ChangeStatus`).
- **Control flow & bindings:** `if`/`else`, `if let`, `while let`, `let ... else`, `match` with nested/Or/`@`/range/struct/enum patterns and guards, `loop`/`while`/`for`, labelled `break`/`continue`, `break` with value, `?`.
- **Functions, traits, closures & iterators:** Free `fn` & `async fn`, `impl` blocks, `&self`/`&mut self` getters returning field references (Q2), private `impl Iterator<Item = T>` helpers (Q3), generics with trait bounds, `#[derive(Copy, Clone, Debug, Display, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]`, user traits with default methods, `Box<dyn Trait>`, non-suspending `Fn`/`FnMut`/`FnOnce` closures, and §2.2 iterator adapters/consumers.
- **Built-in macros:** `println!`, `eprintln!`, `print!`, `format!`, `write!`, `writeln!`, `vec!`, `assert!`, `assert_eq!`, `assert_ne!`, `matches!`, `panic!`, `unreachable!`, `todo!` (with inline format-string variable captures).
- **Modules:** Local `mod` blocks, `use tine_std::...`, and T7 versioned library modules `use lib::<name>::...` (served by `ModuleRegistry` / `module_get`).

### 2.2 Rejected Constructs (`T0001`–`T0205`)
- `unsafe` (`T0001`), explicit `'a` lifetimes (`T0002`), references inside structs/enums (`T0003`), raw pointers (`T0004`), ambient `std` paths & free I/O `std::fs`/`tine_std::fs` (`T0005`, Q1), `Rc`/`Arc`/`RefCell`/`Cell`/atomics (`T0006`), `extern` & `static mut` (`T0007`), `macro_rules!` & non-builtin macros (`T0008`), non-`derive`/`allow` attributes (`T0009`), external crates (`T0010`), `.await` in closures or non-async fns (`T0011`), `const` generics & public/non-iterator `impl Trait` returns (`T0012`), reference returns from free fns (`T0013`), and local borrow/move violations (`T0201`–`T0205`).

## 3. Capabilities & Single Source of Truth

Capability signatures live in [`tine_std/src/cx.rs`](../tine_std/src/cx.rs) and are synchronized by `tine_ifgen` into:
- [`tine_check/src/generated_caps.rs`](../tine_check/src/generated_caps.rs)
- [`docs/generated/eh_tine_dispatch.erl`](generated/eh_tine_dispatch.erl) (`local`: `repo`, `work`, `clock`, `rand`; `brain`: `agents`, `judge`, `exec`, `transcript`, `vc`)
- [`docs/generated/rust_tool_doc.md`](generated/rust_tool_doc.md)

## 4. Wire Protocol, Snapshots, and Fast Path

- **Wire framing (`tine_host`):** `<<FrameLen:32/big, JsonLen:32/big, JsonHeader, RawPayload>>` with `hello`/`welcome` handshake (`vsn = 1`), `check`, `start`, `resume`, `snapshot`, `restore`, `stop`, `module_get`/`module_reply`, and pre-parse `max_frame_bytes` + JSON nesting depth checks.
- **Binary snapshots (`tine_snap`):** Big-endian `TINE` format (`VERSION_V1 = 1`, `VERSION_V2 = 2`) containing bytecode BLAKE3 hash, `siphash13-v1` hasher id, V2 `PathTable`, limits, counters, capability table, heap, frame stack, pending host call, output buffers, per-fn fuel stats, and a 32-byte BLAKE3 trailer, paired with `hmac-sha256:` harness signing helpers.
- **Compiled fast path (`tine_host::fastpath`):** Automatic promotion of pure helpers crossing `10M` fuel/call or `50%` run share, BLAKE3 source+toolchain cache keys, frozen `PathTable` per run, 20-call shadow verification against `tine_vm`, and automatic mismatch blacklisting.
- **Content-addressed CoW overlay (`tine_host::overlay`):** `OverlayFs` wrapping `cx.work` over a read-only base tree with dirty payloads spilled to `OverlayBlobStore` (`MemoryBlobStore` / `FsBlobStore`, keyed by `blake3:`), compact `OverlayManifest` emitted on `snapshot`/`done`, base-tree drift verification, and explicit `overlay_commit`.
- **Server-side VC capability (`cx.vc`):** Brain-routed Grove VC handles (`Vc` -> `VcRepo` -> `VcTree`) with VM + `VcGrantConfig` narrowing, protected-path guards, Grove error mapping, and opt-in `vc_replay_by_object_id` blob-backed replay hydration.

## 5. Resolved §8 Decisions

| # | Question | Resolution | Rationale / Evidence |
| --- | --- | --- | --- |
| **1** | Free I/O (`tine_std::fs::*`) | **No free I/O** (`cx` handles only) | Appendix A.3 forbids ambient authority; `T0005` guides models to `cx.repo`/`cx.work`. |
| **2** | Returning `&T` from `&self` methods | **Allowed** for `&self`/`&mut self` getters rooted in `self` | Verified locally without lifetimes (`T0205` catches dangling locals). |
| **3** | `impl Trait` return position | **Allowed** for private `impl Iterator<Item = T>` helpers | Desugared to monomorphic iterators; rejected on `pub` or non-Iterator traits (`T0012`). |
| **4** | Main baseline language | **JavaScript (Node.js)** alongside **Bash (`eh` stub)** | Native `async`/`await` matches `cx`; both achieved `50/50` parity in [`bench-report.md`](bench-report.md). |
| **5** | Compiled fast path (T7) | **Built & active** (`RustcFastPathRunner` + `wasm-fastpath` feature) | `6/50` (`12%`) benchmark tasks hit `62.7%`–`100.0%` pure fuel share (up to `21.0M` fuel). |
