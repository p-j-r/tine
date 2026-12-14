# `eh-tine` Wire Protocol (`vsn = 2` CBOR / `vsn = 1` JSON)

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

## 2. Handshake & Wire Encoding (`cbor` primary `vsn: 2`, `json` fallback `vsn: 1`)

The first frame on the stream must be either `hello` (-> `welcome`) or `ping` (-> `pong`) with an empty `RawPayload`. `FrameCodec::server_handshake_negotiate` sniffs the encoding of the handshake header before parsing:

- First byte `0xa0..=0xbf` (CBOR map, major type 5) -> CBOR handshake.
- Leading `{` (after optional ASCII JSON whitespace) -> JSON handshake.

```json
// Primary CBOR negotiation (Client -> Server, CBOR map or JSON object)
{ "op": "hello", "vsn": 2, "encoding": "cbor" }

// Server -> Client (encoded in the handshake frame's encoding; all subsequent frames use "cbor")
{ "op": "welcome", "vsn": 2, "protocol": "eh-tine", "encoding": "cbor" }

// JSON fallback (Client -> Server)
{ "op": "hello", "vsn": 1, "encoding": "json" }

// Server -> Client
{ "op": "welcome", "vsn": 1, "protocol": "eh-tine", "encoding": "json" }
```

- **`ping` handshake:** Clients may also start with `{ "op": "ping", "vsn": 2, "encoding": "cbor" }` (or omit `"vsn"` on `ping`, defaulting to `2` for CBOR or `1` for JSON), receiving `{ "op": "pong", "vsn": ..., "protocol": "eh-tine", "encoding": ... }` (plus optional echoed `"id"`). After handshake, `ping` remains available as a keepalive op at any time.
- **Default `"encoding"` by `"vsn"`:** If `"encoding"` is omitted, `vsn: 2` negotiates `"cbor"` and `vsn: 1` negotiates `"json"`.
- **Canonical RFC 8949 §4.2 CBOR requirements (`tine_proto::cbor`):**
  - Definite-length items only (indefinite-length additional info `31` and `0xff` breaks are rejected).
  - Shortest-length unsigned (major 0) and negative (major 1, down to `i64::MIN`) integers only; overlong integer encodings are rejected.
  - Shortest finite IEEE 754 floats (`f16`/`f32`/`f64`); `NaN` and `Infinity` are rejected.
  - Maps (major 5) allow UTF-8 text-string keys (major 3) only and reject duplicate keys. On encode, map keys are sorted in canonical RFC 8949 §4.2.1 order (length-first `(len, bytes)`, equivalent to bytewise lexicographical order of encoded Major 3 headers+bytes).
  - Semantic tags (major 6), unsupported simple values, invalid UTF-8, and trailing bytes are rejected as `invalid_cbor`.
  - Iterative bounds pre-checks (`check_cbor_depth` / `check_json_depth` with `max_json_depth = 64` and `max_frame_bytes = 4 MiB`) run before allocating containers.
  - Optional binary `RawPayload` bytes continue to travel verbatim after `Header` inside the `{packet, 4}` frame.

## 3. Binary `RawPayload` Transfers

Large binary data travels in `RawPayload` rather than integer arrays in `Header`:

- **`start_session` / `start` bytecode:** Set `"bytecode_in_payload": true` with serialized `TBC1` module bytes in `RawPayload`, or pass a cached `"bytecode_hash"` (`"blake3:..."`, populated by `check`) or `"source"`.
- **`snapshot` / `restore`:** `snapshot` emits `TINE` snapshot bytes in `RawPayload`. `restore` accepts either `TINE` bytes in `RawPayload` (with `"source"` or cached `"bytecode_hash"`) or concatenated `[TBC1 bytecode][TINE snapshot]` with `"bytecode_len": byte_size(Tbc)`.
- **`vc.read` reply (`resume`):** Return `{ "ok": true, "result": { "bytes_in_payload": true, "object_id": "blake3:..." } }` (or `"reply": { "ok": true, "value": ... }`, with `object_id` optional unless `vc_replay_by_object_id` verifies it) and raw file bytes in `RawPayload`.
- **`vc.commit` (`host_call`):** Each `args.edits[i]` carries `"path"`, `"content_offset"`, and `"content_len"` indexing into `RawPayload` (or `"content": null` for file deletes).

## 4. Capabilities, `CapProfile`, and Grants

`grant.profile` accepts `"wot"` (default), `"wot-ro"`, `"local"`, `"all"`, `"pure"`, `"none"`, or comma-separated tokens (`vc`, `vc-write`, `repo`, `work`, `agents`, `judge`, `exec`, `transcript`, `clock`, `rand`).

- Setting `grant.repo_dir` automatically enables `CapProfile::REPO` (`cx.repo`).
- Boolean flags `allow_vc`, `allow_agents`, `allow_judge`, `allow_transcript`, `allow_clock`, `allow_rand` (default `true`) and `allow_exec` (default `false`) further narrow active capabilities.
- `grant.vc` (`{ "repos", "ro", "rw", "deny", "protected_paths" }`) enforces path attenuation before brain forwarding; `protected_paths` defaults to `[".wot", ".eh", "OWNERS", "protected_paths"]`.
- **`grant.fs` (`FsGrantConfig`: `{ "ro", "rw", "deny" }`):** Enforces normalized POSIX relative paths and globs monotonically across local `cx.repo` and `cx.work` (including `work_overlay`, `subdir`/`file`/`read_only` handle narrowing, and child `agents.spawn` grants). `deny` overrides both `rw` and `ro`; when `ro` and `rw` are both empty, non-denied paths are permitted (subject to handle writability); when either `ro` or `rw` is non-empty, writes require a matching `rw` rule.
- **Unknown metadata key tolerance:** `GrantConfig`, `FsGrantConfig`, `VcGrantConfig`, and `OverlayGrantConfig` ignore unknown host metadata keys for forward compatibility.

## 5. Control Ops Summary

`HostServer::serve` multiplexes sessions across a bounded worker pool with non-blocking reader/writer threads.

| Direction | `op` | Key Header Fields (`RawPayload` if any) |
|---|---|---|
| C -> S | `ping` | optional `id` (or initial handshake `vsn` / `encoding`) -> replies `pong` (`vsn`, `protocol`, `encoding`, `id`?) |
| C -> S | `check` | `source`, optional `id`, `require_entrypoint` (`true`), `profile` |
| S -> C | `checked` | `ok`, `errors` (`[{severity, code, message, span: {start, end, start_line, start_col, end_line, end_col}, line, col, snippet, help, suggestion}]`), `bytecode_hash`?, `id`? |
| C -> S | `start_session` (alias `start`) | `session_id`, (`source` \| `bytecode_hash` \| `bytecode_in_payload: true` + `TBC1`), `grant`, `limits`, `clock_seed`?, `rand_seed`?, `record_replay_log`? |
| C -> S | `resume` | `session_id`, `call_id`?, (`ok` + `result`? \| `error`?, or legacy `reply: {ok, value?, error?}`) + optional `vc.read` `RawPayload` |
| C -> S | `snapshot` | `session_id` -> replies `snapshot` (`version`, `bytecode_hash`, `hasher_id`, `fuel_used`, `clock_ms`, `rng_state`, `replay_log`, `work_overlay`? + `TINE` payload) |
| C -> S | `restore` | `session_id`, (`source` \| `bytecode_hash` \| `bytecode_len`), `grant`, `limits`, `clock_ms`?, `rng_state`?, `replay_log`?, `allow_migrate`?, `work_overlay`? + `RawPayload` |
| C -> S | `stop_session` (alias `stop`) | `session_id` (drops idle session or preempts active VM via atomic cancel flag; emits no terminal frame) |
| S -> C | `module_get` | `name`, `session_id`? (requests `lib::<name>` during `check`/`start_session`/`restore`) |
| C -> S | `module_reply` | `name`, `found`?, `source`?, `version`?, `blake3_hash`?, `error`? |
| C -> S | `overlay_commit` | `manifest`, `target_dir` -> replies `overlay_committed` (`files_written`, `dirs_created`, `files_removed`) |
| S -> C | `host_call` | `session_id`, `call_id`, `capability`, `method`, `args` (+ optional `vc.commit` `RawPayload`) |
| S -> C | `done` | `session_id`, `result` (`{"ok": true}` \| `{"ok": false, "error": {"kind", "message"}}`), `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `fn_fuel_stats`, `replay_log`, `work_overlay`?, `work_overlay_diff`? |
| S -> C | `limit` | `session_id`, `kind` (`"fuel_exhausted"` \| `"mem_exhausted"` \| `"recursion_depth"` \| `"output"` \| `"host_calls"` \| `"timeout"`), `recoverable` (`true` for `"fuel_exhausted"` / `"mem_exhausted"`, `false` otherwise), `fuel_used`, `peak_memory_bytes` |
| S -> C | `error` | `session_id`?, `id`?, `kind` (`"compile"`, `"panic"`, `"bad_reply"`, `"call_id_mismatch"`, `"limit_exhausted"`, `"invalid_json"`, `"invalid_cbor"`, `"invalid_request"`, `"framing_error"`, `"frame_too_large"`, `"session_exists"`, `"session_not_found"`, `"session_busy"`, `"bytecode_not_cached"`, `"grant_error"`, `"snapshot_mismatch"`, `"vm_error"`, ...), `message`; on `"panic"`: `fn_idx`, `pc`, `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `replay_log` |

### `done.result`, `CheckDiagnostic`, and `panic` Frames

- **Normal completion (`op: "done"`):** Always includes `"result"` distinguishing `Ok(())` (`{"ok": true}`) from guest `Err(TineError)` (`{"ok": false, "error": {"kind": "<TineErrorVariant>", "message": "<bounded <= 64 KiB>"}}`), alongside `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `fn_fuel_stats`, `replay_log`, and any overlay fields. Returning a non-`Result<(), TineError>` value emits `op: "error"` with `"kind": "vm_error"`.
- **`checked.errors` (`CheckDiagnostic`):** Each diagnostic object carries `severity` (`"error"`), `code`, `message`, `span` (`{ start, end, start_line, start_col, end_line, end_col }`), `line`, `col`, `snippet`, `help`, and `suggestion`.
- **Guest panics (`op: "error"`, `"kind": "panic"`):** Include `"fn_idx"`, `"pc"`, `"stdout"`, `"stderr"`, `"fuel_used"`, `"peak_memory_bytes"`, and `"replay_log"`.
- **Writer-thread isolation:** Oversized error payloads are bounded before framing so a single oversized response cannot abort healthy peer sessions on the same connection.

### `call_id` Correlation & Strict Reply Validation (`bad_reply`)

Every `host_call` carries a per-session `"call_id"` (e.g. `"call-1"`). Clients may pass `"call_id"` back on `resume` alongside either flat fields (`{ "op": "resume", "session_id": "...", "call_id": "...", "ok": true, "result": ... }` or `"ok": false, "error": { "code"?: "...", "message": "..." }`) or the nested legacy envelope (`{ "op": "resume", "session_id": "...", "call_id": "...", "reply": { "ok": ..., "value"?: ..., "error"?: ... } }`).

- If `"call_id"` does not match the active pending call, `tine serve` leaves the session idle and emits `op: "error"` with `"kind": "call_id_mismatch"`.
- Before recording into `replay_log` or resuming the VM, `tine serve` validates the reply strictly against the pending `capability.method` schema (`tine_std::reply_schema`):
  - `ok: true` requires `result`/`value` (or `RawPayload` for `vc.read`) and rejects non-null `error`.
  - `ok: false` requires `error` (`{ "message": string, "code"?: string }`) and rejects non-null `result`/`value`.
  - Payload fields require exact field presence, JSON/CBOR types, integer ranges, and matching array lengths (no fail-open defaults).
- If reply validation fails, `tine serve` immediately evicts the session (never leaving a stale idle slot) and emits `op: "error"` with `"kind": "bad_reply"` and `"message": "<cap>.<method>: expected ..., got ..."`.

### Recoverable Limit Retention (`fuel_exhausted` / `mem_exhausted`)

- When a session exhausts `limits.max_fuel` (`fuel_limit`) or `limits.max_memory_bytes` (`mem_bytes`), `tine serve` emits `op: "limit"` with `"kind": "fuel_exhausted"` or `"mem_exhausted"` and `"recoverable": true`, and retains the paused VM in an idle, snapshottable state.
- Sending `resume` directly to a limit-stopped session leaves it idle and emits `op: "error"` with `"kind": "limit_exhausted"`.
- Calling `snapshot` captures the `TINE` snapshot (`RawPayload`) and session metadata; calling `restore` with raised `limits` (`max_fuel` / `max_memory_bytes`) resumes execution from the exact halted instruction (`Vm::resume_after_limit`). Calling `stop_session` / `stop` discards the retained session.
- All other limits (`recursion_depth`, `output`, `host_calls`, `timeout` for `limits.max_time_ms` / `timeout_ms`) emit `"recoverable": false` and discard the session immediately.

### Recoverable vs. Fatal Framing Errors

- **Recoverable (post-`read_exact` body/header decode errors):** `{packet, 4}` stream alignment remains intact, so `tine serve` emits `op: "error"` (preserving best-effort `session_id` / `id` when extractable) and keeps the connection and all sibling sessions alive:
  - `invalid_json`: malformed JSON header.
  - `invalid_cbor`: malformed or non-canonical RFC 8949 CBOR header.
  - `invalid_request`: non-object/non-map header, `HeaderLen` out of bounds, `max_json_depth` (`64`) exceeded, `max_chunk_bytes` (`1 MiB` with `"stream": true`) exceeded, missing/invalid `op`, or invalid request parameters.
- **Fatal (transport / framing-boundary errors):** Occur before or during frame-length / body `read_exact` (`Io`, `UnexpectedEof`, `frame_len < 4`, `frame_len > max_frame_bytes`, or failed `hello`/`ping` handshake). `tine serve` cancels active sessions, wakes pending `module_get` waiters, emits a best-effort final `op: "error"` (`"framing_error"` or `"frame_too_large"`) when writable, and exits non-zero.

## 6. Wot Error Code Mapping

When `resume` sets `"ok": false` with `"error": { "code": "...", "message": "..." }` (either at the top level or under `"reply"`), `tine_proto::map_wot_error_code` maps Wot error codes to `TineError` variants:

| Wot Error Code | `TineError` Variant |
|---|---|
| `not_found`, `purged` | `TineError::NotFound` |
| `acl_denied`, `grant_denied` | `TineError::PermissionDenied` |
| `cas_mismatch`, `ambiguous_prefix` | `TineError::Conflict` |
| `check_failed`, `owners_approval_missing`, `waiting_on_parent` | `TineError::Rejected` |
| `size_limit_exceeded` | `TineError::TooLarge` |
| `brain_unreachable` | `TineError::Unavailable` |
| any other code | `TineError::Other` |

## 7. Host Call Methods (`host_call` / `resume`)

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
| `judge.ask` | `brain` | `{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }` | `JudgeResponse` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `judge.judge` | `brain` | `{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }` | `JudgeResponse` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `judge.noul` | `brain` | `{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }` | `JudgeResponse` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `judge.choice` | `brain` | `{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }` | `JudgeResponse` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `judge.score` | `brain` | `{ input: Value, questions: [JudgeQuestion], opts?: BTreeMap<String, Value> }` | `JudgeResponse` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `judge.check_command` | `brain` | `{ command: string }` | `CommandCheckResult` | `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `exec.run` | `brain` | `{ command: string, opts?: ExecOpts }` | `ExecResult` | `PermissionDenied`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `exec.bash` | `brain` | `{ command: string, opts?: ExecOpts }` | `ExecResult` | `PermissionDenied`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `exec.exec` | `brain` | `{ command: string, opts?: ExecOpts }` | `ExecResult` | `PermissionDenied`, `acl_denied`, `grant_denied`, `size_limit_exceeded`, `brain_unreachable` |
| `transcript.read` | `brain` | `{}` | `[TranscriptTurn] \| string` | `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `brain_unreachable` |
| `transcript.propose_edits` | `brain` | `{ arg: [TranscriptTurn] }` | `{ status: string, sha256: string }` | `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `brain_unreachable` |
| `transcript.stats` | `brain` | `{}` | `TranscriptStats` | `not_found`, `acl_denied`, `grant_denied`, `cas_mismatch`, `brain_unreachable` |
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
