# Tine Benchmark & Demo Fixtures (`fixtures/`)

This directory contains **55 benchmark task fixtures** (`task_01_sql_audit` through `task_55_async_join_ten_reads`) spanning five categories for evaluating Tine against JavaScript (`baseline.js`) and Bash + `eh` CLI (`baseline.sh`), plus a runnable **`task_vc_demo`** fixture demonstrating `cx.vc`.

## Categories

1. **`fanout_audit` (`01`–`12`)** — Fan-out code, security, config, SQL, and API contract audits using `cx.repo.glob`, attenuated `FileCap` grants (`read_only()`), `cx.agents.spawn`, and `join_all`.
   - `task_01_sql_audit` models the exact §3.1 SQL audit example (`src/**/*.rs`).
2. **`triage` (`13`–`24`)** — Log, issue, PR, crash, CVE, and operational triage and classification tasks combining deterministic scanning with selective child-agent triage.
3. **`collect_summarize` (`25`–`36`)** — Data collection and deterministic synthesis exercising `tine_std::json`, `tine_std::csv`, `tine_std::regex`, `tine_std::diff`, `tine_std::hash` (`sha256_str`, `blake3_str`), and `tine_std::path`.
4. **`coordination` (`37`–`44`)** — Multi-agent & capability coordination tasks exercising `join_all`, `join_any`, `agents.send`/`wait`, `judge.ask`, `exec.run`, `transcript.read`/`propose`, narrowed `cx.repo.subdir`/`file`, `cx.clock.now`, and `cx.rand.range`/`shuffle`.
5. **`pure_compute` (`45`–`50`)** — Pure-compute-heavy tasks where an eligible pure Rust helper function (no `.await`, no `cx`, no `println!`, owned arguments & return) performs substantial deterministic work so `tine_bench` can profile pure-function fuel share for Q5/T7.

## Fixture Layout

Each `task_XX_<slug>/` directory contains:

- `fixture.json` — Compatible with `tine_std::host::SimFixture` (`id`, `category`, `prompt`, `clock_seed`, `rand_seed`, `allow_exec`, `transcript_initial`, `transcript_accept_propose`, `agents`, `judge`, `exec`) plus a `checker` block (`stdout_contains`, `stdout_not_contains`, `work_files_exist`, `work_file_contains`).
- `repo/` — Read-only repository input files served via `cx.repo` (or `$EH_REPO_DIR` in Bash).
- `solution.rs` — Valid Rust 2024 Tine program (`use tine_std::prelude::*; pub async fn run(cx: Cx) -> Result<()>`), strictly adhering to the §2.2/§2.3 Tine subset.
- `baseline.js` — Equivalent Node.js async baseline defining `async function run(cx)` and producing identical `stdout` and `cx.work` outputs.
- `baseline.sh` — Equivalent Bash 3.2+ baseline using `$EH_REPO_DIR`, `$EH_WORK_DIR`, and `$EH_CLI` and producing identical `stdout` and work outputs.

## Task Index

| ID | Category | Summary |
|---|---|---|
| `task_01_sql_audit` | `fanout_audit` | §3.1 fan-out unsafe SQL audit across `src/**/*.rs` |
| `task_02_secret_scan` | `fanout_audit` | Fan-out credential/secret scan across `config/**/*` and `src/**/*` |
| `task_03_authz_middleware_audit` | `fanout_audit` | Fan-out RBAC & auth-guard audit across `routes/**/*.rs` |
| `task_04_k8s_manifest_audit` | `fanout_audit` | Fan-out Kubernetes deployment security audit across `deploy/*.yaml` |
| `task_05_api_breaking_change_audit` | `fanout_audit` | Fan-out OpenAPI/endpoint compatibility audit across `specs/*.json` |
| `task_06_iac_terraform_audit` | `fanout_audit` | Fan-out Terraform IAM/SG policy audit across `infra/*.tf` |
| `task_07_xss_template_audit` | `fanout_audit` | Fan-out HTML template XSS audit across `templates/*.html` |
| `task_08_dependency_license_audit` | `fanout_audit` | Fan-out package license compliance audit across `packages/*/manifest.json` |
| `task_09_rate_limit_config_audit` | `fanout_audit` | Fan-out gateway rate-limit & timeout audit across `services/*.toml` |
| `task_10_pii_logging_audit` | `fanout_audit` | Fan-out PII/token logging leak audit across `workers/*.rs` |
| `task_11_dockerfile_hardening_audit` | `fanout_audit` | Fan-out Dockerfile hardening audit across `containers/*/Dockerfile` |
| `task_12_migration_safety_audit` | `fanout_audit` | Fan-out SQL schema migration safety audit across `migrations/*.sql` |
| `task_13_incident_log_triage` | `triage` | Regex severity scan + agent triage on critical service logs |
| `task_14_github_issue_triage` | `triage` | Issue classification & P0/P1/P2 triage across `issues/*.json` |
| `task_15_pr_review_routing` | `triage` | PR changed-file analysis & reviewer routing via agents |
| `task_16_ci_failure_triage` | `triage` | CI failure log categorization & root-cause agent triage |
| `task_17_sentry_stacktrace_triage` | `triage` | Stacktrace signature extraction, deduplication & crash triage |
| `task_18_support_ticket_triage` | `triage` | Customer ticket categorization, SLA scoring & outage escalation |
| `task_19_cve_alert_triage` | `triage` | Dependabot CVE cross-reference against runtime SBOM |
| `task_20_flake_test_triage` | `triage` | Multi-run test history flake rate calculation & agent diagnosis |
| `task_21_canary_metric_triage` | `triage` | Baseline vs canary p99/error-rate regression anomaly triage |
| `task_22_dead_letter_queue_triage` | `triage` | JSONL dead-letter queue grouping & poison-pill agent triage |
| `task_23_lint_warning_triage` | `triage` | Clippy lint regex parsing, severity bucketing & correctness triage |
| `task_24_oom_pod_triage` | `triage` | Kubernetes OOMKilled event & memory headroom triage |
| `task_25_sbom_json_csv_rollup` | `collect_summarize` | Collect package manifests (`json`, `path`) into rollup CSV & JSON |
| `task_26_csv_sales_reconcile` | `collect_summarize` | Multi-region CSV parsing, SKU reconciliation & anomaly summary |
| `task_27_regex_access_log_metrics` | `collect_summarize` | HTTP access log regex extraction, path normalization & metrics JSON |
| `task_28_config_diff_patch_verify` | `collect_summarize` | Unified diff generation, line stats & `apply_patch` verification |
| `task_29_artifact_hash_manifest` | `collect_summarize` | Dual `sha256_str` / `blake3_str` artifact verification vs expected CSV |
| `task_30_path_tree_normalizer` | `collect_summarize` | Path normalization, escape rejection, stem/extension & `glob_match` |
| `task_31_release_notes_changelog` | `collect_summarize` | Conventional commit regex extraction & manifest `diff_lines` changelog |
| `task_32_schema_drift_detector` | `collect_summarize` | Canonical JSON serialization, `blake3_str` & `unified_diff` drift report |
| `task_33_env_matrix_merge` | `collect_summarize` | CSV/JSON env override merge, regex key check & `sha256_str` fingerprint |
| `task_34_test_coverage_rollup` | `collect_summarize` | Coverage CSV rollup with `path::parent`/`file_stem` & `glob_match` |
| `task_35_patch_bundle_apply` | `collect_summarize` | Multi-file `apply_patch` execution with SHA-256 & BLAKE3 receipts |
| `task_36_dedup_snapshot_index` | `collect_summarize` | Canonical JSON snapshot deduplication via `blake3_str` & `sha256_str` |
| `task_37_race_first_verifier` | `coordination` | Mirror verification race using `join_any`, `join_all` & `repo.subdir` |
| `task_38_interactive_agent_steer` | `coordination` | Interactive steering via `agents.spawn`, `agents.send`, `agents.wait` & `repo.file` |
| `task_39_judge_gated_release` | `coordination` | Release gate using `repo.subdir`, `cx.judge.ask` & `cx.clock.now` |
| `task_40_retry_until_tests_pass` | `coordination` | Build/test retry loop using `cx.exec.run`, `agents.spawn`/`wait` & `judge.ask` |
| `task_41_transcript_consensus_loop` | `coordination` | Shared state negotiation using `transcript.read`/`propose`, `judge.ask` & `clock.now` |
| `task_42_rand_canary_sample` | `coordination` | Deterministic shard selection via `rand.shuffle`, `rand.range`, `clock.now` & `join_all` |
| `task_43_exec_diff_judge_pipeline` | `coordination` | `exec.run` + `repo.subdir` + `diff::apply_patch` + `judge.ask` verification pipeline |
| `task_44_attenuated_worker_swarm` | `coordination` | Full attenuated subdir/file grant swarm with `send`/`wait`/`join_any`/`transcript`/`clock` |
| `task_45_graph_shortest_paths` | `pure_compute` | Pure Floyd-Warshall all-pairs shortest paths & reachability matrix |
| `task_46_hash_chain_verify` | `pure_compute` | Pure iterative SHA-256 chain verification & proof-of-work nonce search |
| `task_47_dp_edit_distance_matrix` | `pure_compute` | Pure Levenshtein dynamic-programming scoring matrix across sequence pairs |
| `task_48_prime_sieve_checksum` | `pure_compute` | Pure Sieve of Eratosthenes, twin-prime count & sliding-window checksum |
| `task_49_csv_json_cross_join` | `pure_compute` | Pure relational CSV/JSON cross-join, multi-pass affinity & deterministic ranking |
| `task_50_log_clustering` | `pure_compute` | Pure token normalization & integer-Jaccard log template clustering |

---

## JavaScript Baseline Runtime Convention (`baseline.js`)

Each `baseline.js` defines `async function run(cx)` (without `import`/`export` statements) against an injected async runtime providing:

### `cx` Capabilities
- `cx.repo` / `cx.work` (`Dir`):
  - `await dir.glob(pattern)` -> `Promise<string[]>` (sorted relative paths)
  - `await dir.read_to_string(relPath)` -> `Promise<string>`
  - `await dir.read(relPath)` -> `Promise<number[]>`
  - `await dir.metadata(relPath)` -> `Promise<{ is_file, is_dir, len }>`
  - `await dir.exists(relPath)` -> `Promise<boolean>`
  - `await dir.read_dir(relPath)` -> `Promise<Array<{ name, path, is_file, is_dir }>>`
  - `await dir.file(relPath)` -> `Promise<FileCap>` (`.path()`, `.is_writable()`, `.read_only()`, `await .read_to_string()`, `await .read()`)
  - `await dir.subdir(relPath)` -> `Promise<Dir>`
  - `dir.read_only()` -> `Dir`
  - `await cx.work.write(relPath, contents)` -> `Promise<void>`
  - `await cx.work.write_bytes(relPath, bytes)` -> `Promise<void>`
  - `await cx.work.create_dir_all(relPath)` -> `Promise<void>`
  - `await cx.work.remove_file(relPath)` -> `Promise<void>`
  - `await cx.work.rename(from, to)` -> `Promise<void>`
- `Task`:
  - `Task.new(prompt)` with `.budget_microusd(n)`, `.grant(g)`, `.profile(p)`
- `cx.agents`:
  - `await cx.agents.spawn(task)` -> `Promise<AgentHandle>` (`.id()`)
  - `await cx.agents.send(handle, message)` -> `Promise<void>`
  - `await cx.agents.wait(handle)` -> `Promise<Report>`
  - `await join_all(handles)` -> `Promise<Array<{ ok: boolean, value?: Report, error?: string }>>`
  - `await join_any(handles)` -> `Promise<[number, Report, AgentHandle[]]>`
  - `Report` methods: `.found()`, `.summary()`, `.text()`, `.status()`, `.ok()`, `.data()`
- `cx.judge`:
  - `await cx.judge.ask(state, questions)` -> `Promise<Verdicts>` (`.all_yes()`, `.any_yes()`, `.get(i)`, `.items()`, `.len()`, `.is_empty()`, where each item has `{ question, answer, reason }`)
- `cx.exec`:
  - `await cx.exec.run(cmd, timeoutS)` -> `Promise<ExecResult>` (`{ exit_code, stdout, stderr, success() }`)
- `cx.transcript`:
  - `await cx.transcript.read()` -> `Promise<string>`
  - `await cx.transcript.propose(newJson)` -> `Promise<boolean>`
- `cx.clock`:
  - `await cx.clock.now()` -> `Promise<number>`
- `cx.rand`:
  - `await cx.rand.u64()` -> `Promise<bigint>`
  - `await cx.rand.range(low, high)` -> `Promise<number>`
  - `await cx.rand.shuffle(items)` -> `Promise<void>` (in-place Fisher-Yates using `rand.range`)

### Deterministic JS Stdlib Helpers
- `TineJson`: `.parse(s)`, `.to_string(v)` (canonical sorted object keys), `.to_string_pretty(v)`
- `TineCsv`: `.parse(s)`, `.parse_with_headers(s)`, `.to_csv(rows)`
- `TineRegex`: `.new(pattern)` returning matcher with `.as_str()`, `.is_match(s)`, `.find(s)`, `.find_all(s)`, `.captures(s)`, `.captures_all(s)`, `.replace(s, rep)`, `.replace_all(s, rep)`, `.split(s)`
- `TineDiff`: `.diff_lines(old, new)`, `.unified_diff(old, new, oldName, newName)`, `.apply_patch(base, patch)`
- `TineHash`: `.sha256_str(s)`, `.blake3_str(s)`, `.sha256(bytes)`, `.blake3(bytes)`
- `TinePath`: `.normalize(p)`, `.join(base, child)`, `.parent(p)`, `.file_name(p)`, `.extension(p)`, `.file_stem(p)`, `.glob_match(pattern, p)`

---

## Bash Baseline Runtime Convention (`baseline.sh`)

Each `baseline.sh` is POSIX/Bash 3.2 compatible (`set -euo pipefail`) and receives:

- `EH_REPO_DIR`: Path to the read-only fixture `repo/` directory.
- `EH_WORK_DIR`: Path to a fresh writable work directory.
- `EH_CLI`: Path/command for the stub `eh` CLI (defaults to `eh`).

### `$EH_CLI` Subcommands
- `eh agents spawn --prompt <text> [--budget <microusd>] [--grant <spec>] [--profile <name>]` -> prints agent ID (e.g. `agent-1`)
- `eh agents send --id <agent_id> --message <text>` -> records follow-up message
- `eh agents wait --id <agent_id>` -> prints JSON `Report`: `{"found":bool,"summary":str,"text":str,"status":str,"ok":bool,"data":json}`
- `eh agents join_all <agent_id>...` -> prints JSON array: `[{"ok":bool,"report":{...}}, ...]`
- `eh agents join_any <agent_id>...` -> prints JSON object: `{"index":int,"report":{...},"remaining":[...]}`
- `eh judge ask --state <text> --question <q> [--question <q>...]` -> prints JSON: `{"verdicts":[{"question":str,"answer":bool,"reason":str}, ...]}`
- `eh exec run --cmd <cmd> [--timeout <secs>]` -> prints JSON: `{"exit_code":int,"stdout":str,"stderr":str}` (exits non-zero if `allow_exec == false`)
- `eh transcript read` -> prints raw transcript JSON string
- `eh transcript propose --json <new_json>` -> prints `true` or `false` (exit 0)
- `eh clock now` -> prints current epoch millisecond integer and increments clock
- `eh rand u64` -> prints deterministic SplitMix64 unsigned 64-bit integer
- `eh rand range --low <u64> --high <u64>` -> prints deterministic integer in `[low, high)`

---

## Runnable `cx.vc` Demo (`fixtures/task_vc_demo/`)

`fixtures/task_vc_demo/` demonstrates simulated Wot (`cx.vc`) capabilities without local filesystem setup:

- `fixtures/task_vc_demo/fixture.json` — Strictly validated `SimFixture` defining repository `"demo-app"` (`main@1` and `main@tip`, reverse-chronological `log`, `deny_paths`).
- `fixtures/task_vc_demo/task.rs` — Runnable Tine program exercising `cx.vc.repo`, `at`, `list`, `read`, `search`, `diff` (including `/dev/null` headers for added/deleted files), path-filtered `log`, and in-memory `commit`.

Run with:
```sh
tine check fixtures/task_vc_demo/task.rs
tine run fixtures/task_vc_demo/task.rs --fixture fixtures/task_vc_demo
```

---

## `fixture.json` Schema Reference (`#[serde(deny_unknown_fields)]`)

All structs in `tine_std::host` (`SimFixture`, `SimVcFixture`, `SimVcRepo`, `AgentReplyRule`, `JudgeReplyRule`, `ExecReplyRule`) reject unknown fields via `#[serde(deny_unknown_fields)]` to catch schema typos early. Benchmark suite fixtures (`task_01`–`task_55`) additionally embed a top-level `"checker"` object parsed by the benchmark runner envelope (`FixtureJsonFile`).

### Top-Level `SimFixture` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `id` | `string` | `""` | Fixture identifier |
| `category` | `string` | `""` | Benchmark/demo category (`fanout_audit`, `triage`, `collect_summarize`, `coordination`, `pure_compute`, `vc_demo`) |
| `prompt` | `string` | `""` | Human task description |
| `clock_seed` | `u64` | `1700000000000` | Initial virtual clock timestamp (epoch ms) |
| `rand_seed` | `u64` | `8388356651071860324` (`0x74696e6572616e64`) | Initial SplitMix64 PRNG seed |
| `agents` | `AgentReplyRule[]` | `[]` | Ordered match rules for `cx.agents.spawn`/`wait`/`join_*` |
| `judge` | `JudgeReplyRule[]` | `[]` | Ordered match rules for `cx.judge.ask` |
| `exec` | `ExecReplyRule[]` | `[]` | Ordered match rules for `cx.exec.run` |
| `transcript_initial` | `string` | `""` | Initial `cx.transcript` JSON payload |
| `transcript_accept_propose` | `bool` | `true` | Whether `cx.transcript.propose` accepts updates |
| `allow_exec` | `bool` | `true` | Whether `cx.exec` is permitted for the run |
| `vc` | `SimVcFixture` | `{"repos": {}}` | Simulated `cx.vc` repositories |

### Reply Rule Structs

#### `AgentReplyRule`

| Field | Type | Default | Description |
|---|---|---|---|
| `prompt_contains` | `string` | `""` | Substring matched against child `Task` prompt (empty matches any prompt) |
| `found` | `bool` | `false` | `Report.found` flag |
| `summary` | `string` | `""` | `Report.summary` text |
| `text` | `string` | `""` | `Report.text` body |
| `status` | `string` | `"ok"` | `Report.status` string |
| `ok` | `bool` | `true` | `Report.ok` flag |
| `data` | `JsonValue` | `null` | `Report.data` arbitrary JSON payload |

#### `JudgeReplyRule`

| Field | Type | Default | Description |
|---|---|---|---|
| `state_contains` | `string` | `""` | Substring matched against `cx.judge.ask` `state` (empty matches any state) |
| `question_contains` | `string` | `""` | Substring matched against each question (empty matches any question) |
| `answer` | `bool` | `false` | Verdict boolean answer |
| `reason` | `string` | `""` | Verdict explanation |

#### `ExecReplyRule`

| Field | Type | Default | Description |
|---|---|---|---|
| `cmd_contains` | `string` | `""` | Substring matched against command string (empty matches any command) |
| `exit_code` | `i32` | `0` | Process exit code |
| `stdout` | `string` | `""` | Captured standard output |
| `stderr` | `string` | `""` | Captured standard error |

### `SimVcFixture` & `SimVcRepo` (`vc`)

#### `SimVcFixture`

| Field | Type | Default | Description |
|---|---|---|---|
| `repos` | `map<string, SimVcRepo>` | `{}` | Map of repository name -> simulated repo state |

#### `SimVcRepo`

| Field | Type | Default | Description |
|---|---|---|---|
| `revisions` | `map<string, map<string, string>>` | `{}` | Map of revision selector (`"main@tip"`, `"main@1"`, `"rev:..."`) -> `{ rel_path -> utf8_contents }` |
| `log` | `LogEntry[]` | `[]` | Reverse-chronological commit log; when omitted/empty, synthesized automatically from `revisions` |
| `blame` | `map<string, BlameLine[]>` | `{}` | Map of normalized `rel_path` -> per-line blame entries |
| `findings` | `map<string, Diagnostic[]>` | `{}` | Map of `change_id` -> static diagnostics |
| `statuses` | `map<string, ChangeStatus>` | `{}` | Map of `change_id` -> change review/conflict status |
| `checks` | `map<string, CheckRun>` | `{}` | Map of `change_id` -> CI check result |
| `submits` | `map<string, SubmitStatus>` | `{}` | Map of `change_id` -> scripted submit outcome |
| `deny_paths` | `string[]` | `[]` | Path prefixes or globs returning `acl_denied` (`PermissionDenied`) on read/write |

#### Nested `cx.vc` Record Types

- **`LogEntry`**: `{ "seq": u64, "rev": string, "by": string, "desc": string, "ts": u64 }`
- **`BlameLine`**: `{ "line_no": u32, "main_seq": u64, "rev": string, "by": string }`
- **`Diagnostic`**: `{ "path": string, "start_line": u32, "end_line": u32, "severity": string, "rule_id": string, "message": string }`
- **`ChangeStatus`**: `{ "status": string, "rev_id": string, "conflicts": string[] }`
- **`CheckRun`**: `{ "passed": bool, "action_result_ids": string[] }`
- **`SubmitStatus`**: `{ "state": string, "main_seq": u64 | null }`

### Benchmark `checker` Envelope (Optional Outside `SimFixture`)

Used by `tine_bench`, `tine_vm`, and `tine_oracle` via `#[serde(flatten)] sim: SimFixture`:

| Field | Type | Default | Description |
|---|---|---|---|
| `stdout_contains` | `string[]` | `[]` | Substrings required in program `stdout` |
| `stdout_not_contains` | `string[]` | `[]` | Substrings forbidden in program `stdout` |
| `work_files_exist` | `string[]` | `[]` | Relative paths required inside `cx.work` |
| `work_file_contains` | `map<string, string>` | `{}` | Map of `cx.work` relative path -> required substring |

### Minimal `fixture.json` Example (`cx.vc` + `agents`)

```json
{
  "id": "vc_audit_example",
  "category": "vc_demo",
  "clock_seed": 1700000000000,
  "rand_seed": 42,
  "allow_exec": false,
  "agents": [
    {
      "prompt_contains": "src/db.rs",
      "found": true,
      "summary": "dynamic SQL string formatting",
      "text": "Replace format! with parameterized binding",
      "status": "ok",
      "ok": true,
      "data": { "severity": "high" }
    }
  ],
  "vc": {
    "repos": {
      "app": {
        "revisions": {
          "main@1": { "src/db.rs": "const Q: &str = \"SELECT 1\";\n" },
          "main@tip": {
            "src/db.rs": "fn q(id: i64) -> String { format!(\"SELECT {id}\") }\n",
            "src/new.rs": "pub fn added() {}\n"
          }
        },
        "deny_paths": ["secrets"]
      }
    }
  }
}
```
