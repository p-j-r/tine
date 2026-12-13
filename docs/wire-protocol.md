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
| S -> C | `done` | `session_id`, `stdout`, `stderr`, `fuel_used`, `peak_memory_bytes`, `fn_fuel_stats`, `replay_log`, `work_overlay`?, `work_overlay_diff`? |
| S -> C | `limit` | `session_id`, `kind` (`"fuel"` \| `"memory"` \| `"recursion_depth"` \| `"output"` \| `"host_calls"` \| `"time"` for `limits.max_time_ms`), `fuel_used`, `peak_memory_bytes` |
| S -> C | `error` | `session_id`?, `kind` (`"compile"`, `"panic"`, `"invalid_request"`, `"session_exists"`, `"session_not_found"`, `"session_busy"`, `"bytecode_not_cached"`, `"grant_error"`, `"snapshot_mismatch"`, `"vm_error"`, ...), `message` |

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
