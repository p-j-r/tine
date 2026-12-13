# `eh-tine` Wire Protocol (`vsn = 1`)

Concise specification for the `tine serve` framed protocol implemented in `tine_proto` and `tine_host`.

## 1. Frame Binary Layout & Erlang Port Invocation

Every message on the stream is a single `{packet, 4}` big-endian frame:

```erlang
<<FrameLen:32/big-unsigned, HeaderLen:32/big-unsigned, Header:HeaderLen/binary, RawPayload/binary>>
```

- `FrameLen` equals `4 + HeaderLen + byte_size(RawPayload)` (default max `4 MiB`, `max_chunk_bytes = 1 MiB`, `max_json_depth = 64`). Bounds are checked before allocation or header decoding.
- **Erlang Port (`--nouse-stdio`):** Launch `tine serve --nouse-stdio` so the protocol reads from fd `3` and writes to fd `4` (keeping stray stdout/panic output isolated from `{packet, 4}` framing):

```erlang
open_port({spawn_executable, TineExe}, [
  {args, ["serve", "--nouse-stdio"]},
  nouse_stdio, {packet, 4}, binary, exit_status
])
```

(`tine serve` without `--nouse-stdio` uses `stdin`/`stdout`.)

## 2. Handshake & Wire Encoding (`json` | `etf`)

`hello` and `welcome` are always JSON-encoded headers with empty `RawPayload`.

```json
// Client -> Server
{ "op": "hello", "vsn": 1, "encoding": "etf" }

// Server -> Client
{ "op": "welcome", "vsn": 1, "protocol": "eh-tine", "encoding": "etf" }
```

- `"encoding"` is optional (`"json"` default, or `"etf"` for Erlang External Term Format v131).
- When `"etf"` is negotiated, every subsequent frame `Header` is an ETF-encoded map. Tine encodes all map keys and strings as `BINARY_EXT` UTF-8 binaries and emits only permanent built-in atoms (`nil`, `true`, `false`), so `erlang:binary_to_term(Header, [safe])` never raises `badarg` or leaks into the BEAM atom table.

## 3. Binary `RawPayload` Transfers

Large binary data travels in `RawPayload` rather than JSON integer arrays:

- **`start` bytecode:** Set `"bytecode_in_payload": true` with serialized `TBC1` module bytes in `RawPayload`, or pass a cached `"bytecode_hash"` (`"blake3:..."`, populated by `check`) or `"source"`.
- **`snapshot` / `restore`:** `snapshot` emits `TINE` snapshot bytes in `RawPayload`. `restore` accepts either `TINE` bytes in `RawPayload` (with `"source"` or cached `"bytecode_hash"`) or concatenated `[TBC1 bytecode][TINE snapshot]` with `"bytecode_len": byte_size(Tbc)`.
- **`vc.read` reply (`resume`):** Return `{ "ok": true, "value": { "bytes_in_payload": true, "object_id": "blake3:..." } }` (`object_id` optional unless `vc_replay_by_object_id` verifies it) with raw file bytes in `RawPayload`.
- **`vc.commit` (`host_call`):** Each `args.edits[i]` carries `"path"`, `"content_offset"`, and `"content_len"` indexing into `RawPayload` (or `"content": null` for file deletes).

## 4. Capabilities, `CapProfile`, and Grants

`grant.profile` accepts `"wot"` (default), `"wot-ro"`, `"local"`, `"all"`, `"pure"`, `"none"`, or comma-separated tokens (`vc`, `vc-write`, `repo`, `work`, `agents`, `judge`, `exec`, `transcript`, `clock`, `rand`).

- Setting `grant.repo_dir` automatically enables `CapProfile::REPO` (`cx.repo`).
- Boolean flags `allow_vc`, `allow_agents`, `allow_judge`, `allow_transcript`, `allow_clock`, `allow_rand` (default `true`) and `allow_exec` (default `false`) further narrow active capabilities.
- `grant.vc` (`{ "repos", "ro", "rw", "deny", "protected_paths" }`) enforces path attenuation before brain forwarding; `protected_paths` defaults to `[".wot", ".eh", "OWNERS", "protected_paths"]`.

## 5. Control Ops Summary

`HostServer::serve` multiplexes sessions across a bounded worker pool with non-blocking reader/writer threads.

| Direction | `op` | Key Header Fields (`RawPayload` if any) |
|---|---|---|
| C -> S | `check` | `source`, optional `id`, `require_entrypoint` (`true`), `profile` |
| S -> C | `checked` | `ok`, `errors` (`[{code, message, line, col, snippet, help}]`), `bytecode_hash`?, `id`? |
| C -> S | `start` | `session_id`, (`source` \| `bytecode_hash` \| `bytecode_in_payload: true` + `TBC1`), `grant`, `limits`, `clock_seed`?, `rand_seed`?, `record_replay_log`? |
| C -> S | `resume` | `session_id`, `reply` (`{ok, value?, error?}`) + optional `vc.read` `RawPayload` |
| C -> S | `snapshot` | `session_id` -> replies `snapshot` (`version`, `bytecode_hash`, `hasher_id`, `fuel_used`, `clock_ms`, `rng_state`, `replay_log`, `work_overlay`? + `TINE` payload) |
| C -> S | `restore` | `session_id`, (`source` \| `bytecode_hash` \| `bytecode_len`), `grant`, `limits`, `clock_ms`?, `rng_state`?, `replay_log`?, `allow_migrate`?, `work_overlay`? + `RawPayload` |
| C -> S | `stop` | `session_id` (drops idle session or preempts active VM via atomic cancel flag; emits no terminal frame) |
| S -> C | `module_get` | `name`, `session_id`? (requests `lib::<name>` during `check`/`start`/`restore`) |
| C -> S | `module_reply` | `name`, `found`?, `source`?, `version`?, `blake3_hash`?, `error`? |
| C -> S | `overlay_commit` | `manifest`, `target_dir` -> replies `overlay_committed` (`files_written`, `dirs_created`, `files_removed`) |
| S -> C | `host_call` | `session_id`, `capability`, `method`, `args` (+ optional `vc.commit` `RawPayload`) |
| S -> C | `done` | `session_id`, `result` (`{"ok": true}` \| `{"ok": false, "error": {"kind", "message"}}`), `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `fn_fuel_stats`, `replay_log`, `work_overlay`?, `work_overlay_diff`? |
| S -> C | `limit` | `session_id`, `kind` (`"fuel"` \| `"memory"` \| `"recursion_depth"` \| `"output"` \| `"host_calls"` \| `"time"` for `limits.max_time_ms`), `fuel_used`, `peak_memory_bytes` |
| S -> C | `error` | `session_id`?, `id`?, `kind` (`"compile"`, `"panic"`, `"bad_reply"`, `"invalid_json"`, `"invalid_etf"`, `"invalid_request"`, `"framing_error"`, `"frame_too_large"`, `"session_exists"`, `"session_not_found"`, `"session_busy"`, `"bytecode_not_cached"`, `"grant_error"`, `"snapshot_mismatch"`, `"vm_error"`, ...), `message`; on `"panic"`: `fn_idx`, `pc`, `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `replay_log` |

### `done.result` and `panic` Frames

- **Normal completion (`op: "done"`):** Always includes `"result"` distinguishing `Ok(())` (`{"ok": true}`) from guest `Err(TineError)` (`{"ok": false, "error": {"kind": "<TineErrorVariant>", "message": "<bounded <= 64 KiB>"}}`), alongside `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `fn_fuel_stats`, `replay_log`, and any overlay fields. Returning a non-`Result<(), TineError>` value emits `op: "error"` with `"kind": "vm_error"`.
- **Guest panics (`op: "error"`, `"kind": "panic"`):** Include `"fn_idx"`, `"pc"`, `"stdout"`, `"stderr"`, `"fuel_used"`, `"peak_memory_bytes"`, and `"replay_log"`.
- **Writer-thread isolation:** Oversized error payloads are bounded before framing so a single oversized response cannot abort healthy peer sessions on the same connection.

### Strict Reply Validation (`bad_reply`)

Before recording into `replay_log` or resuming the VM, `tine serve` validates `resume.reply` strictly against the pending `capability.method` schema (`tine_std::reply_schema`):

- `ok: true` requires `value` (or `RawPayload` for `vc.read`) and rejects non-null `error`.
- `ok: false` requires `error` (`{ "message": string, "code"?: string }`) and rejects non-null `value`.
- Payload fields require exact field presence, JSON types, integer ranges, and matching array lengths (no fail-open defaults).

If validation fails, `tine serve` immediately evicts the session (never leaving a stale idle slot) and emits `op: "error"` with `"kind": "bad_reply"` and `"message": "<cap>.<method>: expected ..., got ..."`.

### Recoverable vs. Fatal Framing Errors

- **Recoverable (post-`read_exact` body/header decode errors):** `{packet, 4}` stream alignment remains intact, so `tine serve` emits `op: "error"` (preserving best-effort `session_id` / `id` when extractable) and keeps the connection and all sibling sessions alive:
  - `invalid_json`: malformed JSON header.
  - `invalid_etf`: malformed ETF v131 header.
  - `invalid_request`: non-object header, `HeaderLen` out of bounds, `max_json_depth` (`64`) exceeded, `max_chunk_bytes` (`1 MiB` with `"stream": true`) exceeded, missing/invalid `op`, or invalid request parameters.
- **Fatal (transport / framing-boundary errors):** Occur before or during frame-length / body `read_exact` (`Io`, `UnexpectedEof`, `frame_len < 4`, `frame_len > max_frame_bytes`, or failed `hello`/`welcome` handshake). `tine serve` cancels active sessions, wakes pending `module_get` waiters, emits a best-effort final `op: "error"` (`"framing_error"` or `"frame_too_large"`) when writable, and exits non-zero.

## 6. Wot Error Code Mapping

When `resume.reply` sets `"ok": false` with `"error": { "code": "...", "message": "..." }`, `tine_proto::map_wot_error_code` maps Wot error codes to `TineError` variants:

| Wot Error Code | `TineError` Variant |
|---|---|
| `not_found`, `purged` | `TineError::NotFound` |
| `acl_denied`, `grant_denied` | `TineError::PermissionDenied` |
| `cas_mismatch`, `ambiguous_prefix` | `TineError::Conflict` |
| `check_failed`, `owners_approval_missing`, `waiting_on_parent` | `TineError::Rejected` |
| `size_limit_exceeded` | `TineError::TooLarge` |
| `brain_unreachable` | `TineError::Unavailable` |
| any other code | `TineError::Other` |

## 7. Reference Client (`docs/examples/serve_client.py`)

A minimal, zero-dependency Python 3 reference client is included at `docs/examples/serve_client.py`. It launches `tine serve` and demonstrates the end-to-end `{packet, 4}` lifecycle:

1. `hello` / `welcome` handshake (`vsn = 1`).
2. `start` a session and intercept a `host_call` (`clock.now`).
3. `snapshot` the suspended session (and inspect the `TINE` snapshot bytes with `tine snap inspect`).
4. `restore` into a new session, send `resume` with the host reply, and verify `done.result.ok == true`.

Run it from the repository root or an extracted release archive:

```bash
python3 docs/examples/serve_client.py
```

## 8. Host Call Methods (`host_call` / `resume`)

<!-- BEGIN IFGEN WIRE METHODS -->
<!-- Generated by tine_ifgen from tine_std/src/cx.rs and tine_std/src/reply_schema.rs. DO NOT EDIT THIS SECTION. -->

| Method | Routing | Args Shape | Ok Value Shape | Error Codes |
| --- | --- | --- | --- | --- |
| `repo.glob` | `local` | `{ root: string, pattern: string }` | `[string]` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.read_to_string` | `local` | `{ root: string, path: string }` | `string` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.read` | `local` | `{ root: string, path: string }` | `[u8]` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.metadata` | `local` | `{ root: string, path: string }` | `{ is_file: bool, is_dir: bool, len: u64 }` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.exists` | `local` | `{ root: string, path: string }` | `bool` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.read_dir` | `local` | `{ root: string, path: string }` | `[{ name: string, path: string, is_file: bool, is_dir: bool }]` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.file` | `local` | `{ root: string, path: string, writable: bool }` | `{ path: string, writable: bool }` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.subdir` | `local` | `{ root: string, path: string, writable: bool }` | `{ root: string, writable: bool }` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `repo.write` | `local` | `{ root: string, path: string, contents: string }` | `null` | `PermissionDenied` |
| `repo.write_bytes` | `local` | `{ root: string, path: string, bytes: [u8] }` | `null` | `PermissionDenied` |
| `repo.create_dir_all` | `local` | `{ root: string, path: string }` | `null` | `PermissionDenied` |
| `repo.remove_file` | `local` | `{ root: string, path: string }` | `null` | `PermissionDenied` |
| `repo.rename` | `local` | `{ root: string, from: string, to: string }` | `null` | `PermissionDenied` |
| `work.glob` | `local` | `{ root: string, pattern: string }` | `[string]` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.read_to_string` | `local` | `{ root: string, path: string }` | `string` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.read` | `local` | `{ root: string, path: string }` | `[u8]` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.metadata` | `local` | `{ root: string, path: string }` | `{ is_file: bool, is_dir: bool, len: u64 }` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.exists` | `local` | `{ root: string, path: string }` | `bool` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.read_dir` | `local` | `{ root: string, path: string }` | `[{ name: string, path: string, is_file: bool, is_dir: bool }]` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.file` | `local` | `{ root: string, path: string, writable: bool }` | `{ path: string, writable: bool }` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.subdir` | `local` | `{ root: string, path: string, writable: bool }` | `{ root: string, writable: bool }` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.write` | `local` | `{ root: string, path: string, contents: string }` | `null` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.write_bytes` | `local` | `{ root: string, path: string, bytes: [u8] }` | `null` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.create_dir_all` | `local` | `{ root: string, path: string }` | `null` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.remove_file` | `local` | `{ root: string, path: string }` | `null` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `work.rename` | `local` | `{ root: string, from: string, to: string }` | `null` | `PermissionDenied`, `NotFound`, `InvalidInput`, `Io` |
| `agents.spawn` | `brain` | `{ prompt: string, budget_microusd?: u64, profile?: string, grants: [Grant] }` | `{ id: string }` | `not_found`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `agents.send` | `brain` | `{ id: string, message: string }` | `null` | `not_found`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `agents.wait` | `brain` | `{ id: string }` | `Report { found: bool, summary: string, text: string, status: string, ok: bool, data: json }` | `not_found`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `agents.join_all` | `brain` | `{ ids: [string] }` | `[{ ok: true, report: Report } \| { ok: false, error: string \| { code?: string, message: string } } \| Report] (len == ids.len())` | `not_found`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `agents.join_any` | `brain` | `{ ids: [string] }` | `{ index: usize, report: Report }` | `InvalidInput`, `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `judge.ask` | `brain` | `{ state: string, questions: [string] }` | `{ verdicts: [{ question: string, answer: bool, reason: string }] }` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `exec.run` | `brain` | `{ cmd: string, timeout_s: u64 }` | `{ exit_code: i32, stdout: string, stderr: string }` | `PermissionDenied`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `transcript.read` | `brain` | `{}` | `string` | `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `brain_unreachable` |
| `transcript.propose` | `brain` | `{ new_json: string }` | `bool` | `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `brain_unreachable` |
| `clock.now` | `local` | `{}` | `u64` | `PermissionDenied` |
| `rand.u64` | `local` | `{}` | `u64 \| string(u64)` | `PermissionDenied` |
| `rand.range` | `local` | `{ low: string(u64) \| u64, high: string(u64) \| u64 }` | `u64 \| string(u64)` | `PermissionDenied`, `InvalidInput` |
| `vc.repo` | `brain` | `{ repo: string }` | `{ writable: bool, repo?: string }` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.at` | `brain` | `{ repo: string, rev: string, writable: bool }` | `{ writable: bool, rev?: string }` | `not_found`, `acl_denied`, `grant_denied`, `ambiguous_prefix`, `brain_unreachable` |
| `vc.subdir` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, path: string }` | `{ writable: bool, root?: string }` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.read` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, path: string }` | `[u8] \| { bytes: [u8], object_id?: string } \| { bytes_in_payload: true, object_id?: string } (+ RawPayload)` | `not_found`, `purged`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `vc.list` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, path: string }` | `[{ name: string, kind: string, size: u64 }]` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.stat` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, path: string }` | `{ kind: string, size: u64, executable: bool }` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.diff` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, a: string, b: string }` | `string` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.search` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, regex: string, paths: [string] \| null }` | `[{ path: string, line_no: u32, text: string }]` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.log` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, path: string \| null, limit: u32 }` | `[{ seq: u64, rev: string, by: string, desc: string, ts: u64 }]` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.blame` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, path: string }` | `[{ line_no: u32, main_seq: u64, rev: string, by: string }]` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.findings` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, change_id: string }` | `[{ path: string, start_line: u32, end_line: u32, severity: string, rule_id: string, message: string }]` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.status` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, change_id: string }` | `{ status: string, rev_id: string, conflicts: [string] }` | `not_found`, `acl_denied`, `grant_denied`, `brain_unreachable` |
| `vc.commit` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, base_rev: string, change_id: string, expected_change_rev: string, edits: [{ path: string, content: [u8] \| null } \| { path: string, content_offset: usize, content_len: usize }], description: string } (+ optional RawPayload)` | `{ change_id: string, rev_id: string }` | `PermissionDenied`, `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `size_limit_exceeded`, `brain_unreachable` |
| `vc.check` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, change_id: string, affected: bool }` | `{ passed: bool, action_result_ids: [string] }` | `not_found`, `acl_denied`, `grant_denied`, `check_failed`, `brain_unreachable` |
| `vc.submit` | `brain` | `{ repo: string, rev: string, root: string, writable: bool, change_id: string, expected_rev: string, stack: bool }` | `{ state: string, main_seq: u64 \| null }` | `PermissionDenied`, `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `check_failed`, `owners_approval_missing`, `waiting_on_parent`, `brain_unreachable` |

<!-- END IFGEN WIRE METHODS -->
