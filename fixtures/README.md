# Tine Benchmark & Demo Fixtures (`fixtures/`)

This directory contains **56 fixtures**: **55 benchmark task fixtures** (`task_01_sql_audit` through `task_55_async_join_ten_reads`) spanning five categories for evaluating Tine VM against `rustc` (`solution.rs`), plus a runnable **`task_vc_demo`** fixture (`task.rs`) demonstrating `cx.vc`.

> **Note (v0.3.0):** The JS and Bash baseline runners/scripts were retired in v0.3.0 and remain archived under git tag `archive/v0.2.0-fastpath-and-baselines`. `tine_bench` focuses on Tine VM vs `rustc` bit-exact parity (`stdout` and `work/`) and latency across all 55 `task_*` fixtures.

## Categories

1. **`fanout_audit` (`01`–`12`, `55`)** — Fan-out code, security, config, SQL, API contract audits, and async fan-out reads using `cx.repo.glob`, attenuated `FileCap` grants (`read_only()`), `cx.agents.spawn`, `async ||` / `async move` futures, `join_all`, and `join_any`.
   - `task_01_sql_audit` models the exact §3.1 SQL audit example (`src/**/*.rs`).
2. **`triage` (`13`–`24`, `53`)** — Log, issue, PR, crash, CVE, alert-attribute, and operational triage tasks combining deterministic scanning with selective child-agent triage.
3. **`collect_summarize` (`25`–`36`, `51`, `52`, `54`)** — Data collection and deterministic synthesis exercising `tine_std::{json, csv, regex, diff, hash, path}`, B1 numeric types + `std::error::Error` `?`, custom `Iterator`/`ops`/`fmt` impls, and `Rc`/`RefCell`/`Weak`/`Cell` trees.
4. **`coordination` (`37`–`44`)** — Multi-agent & capability coordination tasks exercising `join_all`, `join_any`, `agents.send`/`wait`, `cx.judge` (`ask`/`noul`), `cx.exec.run` (`ExecOpts`), `cx.transcript` (`read`/`propose_edits`/`stats`), narrowed `cx.repo.subdir`/`file`, `cx.clock.now`, and `cx.rand.range`/`shuffle`.
5. **`pure_compute` (`45`–`50`)** — Pure-compute-heavy tasks where helper functions perform substantial deterministic work so `tine_bench` can profile VM fuel usage and memory vs `rustc`.

## Fixture Layout

Each `task_XX_<slug>/` directory contains:

- `fixture.json` — Compatible with `tine_std::host::SimFixture` (`id`, `category`, `prompt`, `clock_seed`, `rand_seed`, `allow_exec`, `transcript_initial`, `transcript_accept_propose`, `transcript_stats`, `agents`, `judge`, `check_command`, `exec`, `vc`) plus a `checker` block (`stdout_contains`, `stdout_not_contains`, `work_files_exist`, `work_file_contains`).
- `repo/` — Read-only repository input files served via `cx.repo`.
- `solution.rs` — Valid Rust 2024 Tine program (`use tine_std::prelude::*; pub async fn run(cx: Cx) -> Result<()>`), strictly adhering to the Tine subset.

Validate all 56 fixture manifests, relative paths, `repo/` trees, `vc.repos`, and entrypoints with:

```sh
cargo run -p tine_dev -- fixture validate fixtures
cargo run -p tine_dev -- fixture validate fixtures --check-source
```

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
| `task_39_judge_gated_release` | `coordination` | Release gate using `repo.subdir`, `cx.judge.ask` (`JudgeQuestion::noul` -> `JudgeResponse`) & `cx.clock.now` |
| `task_40_retry_until_tests_pass` | `coordination` | Build/test retry loop using `cx.exec.run` (`ExecOpts`, `ExecResult::success`), `agents.spawn`/`wait` & `cx.judge.noul` |
| `task_41_transcript_consensus_loop` | `coordination` | Shared state negotiation using `transcript.read` (`Vec<TranscriptTurn>`), `transcript.propose_edits`, `transcript.stats`, `judge.ask` & `clock.now` |
| `task_42_rand_canary_sample` | `coordination` | Deterministic shard selection via `rand.shuffle`, `rand.range`, `clock.now` & `join_all` |
| `task_43_exec_diff_judge_pipeline` | `coordination` | `exec.run` (`ExecOpts`) + `repo.subdir` + `diff::apply_patch` + `judge.ask` (`JudgeQuestion::noul`) verification pipeline |
| `task_44_attenuated_worker_swarm` | `coordination` | Full attenuated subdir/file grant swarm with `send`/`join_any`/`join_all`, `transcript.read`/`propose_edits` & `clock.now` |
| `task_45_graph_shortest_paths` | `pure_compute` | Pure Floyd-Warshall all-pairs shortest paths & reachability matrix |
| `task_46_hash_chain_verify` | `pure_compute` | Pure iterative SHA-256 chain verification & proof-of-work nonce search |
| `task_47_dp_edit_distance_matrix` | `pure_compute` | Pure Levenshtein dynamic-programming scoring matrix across sequence pairs |
| `task_48_prime_sieve_checksum` | `pure_compute` | Pure Sieve of Eratosthenes, twin-prime count & sliding-window checksum |
| `task_49_csv_json_cross_join` | `pure_compute` | Pure relational CSV/JSON cross-join, multi-pass affinity & deterministic ranking |
| `task_50_log_clustering` | `pure_compute` | Pure token normalization & integer-Jaccard log template clustering |
| `task_51_numeric_types_and_error` | `collect_summarize` | Custom `std::error::Error` `?` conversion + `i8`/`i16`/`u16`/`isize`/`i128`/`u128`/`f32` aggregations |
| `task_52_custom_iter_ops_fmt` | `collect_summarize` | Custom `RingLog` iterators, `std::ops` traits & `std::fmt::{Display, Debug}` formatting |
| `task_53_harmless_attributes` | `triage` | Alert triage exercising harmless Rust attributes (`#[inline]`, `#[must_use]`, `#[cold]`, `#[allow]`, etc.) |
| `task_54_rc_refcell_weak_tree` | `collect_summarize` | Shared `Rc<RefCell<TreeNode>>` + `Weak` parent pointers + `Cell<i64>` counters |
| `task_55_async_join_ten_reads` | `fanout_audit` | 10 `async move` repo reads with `join_all` + `async ||` closure with `join_any` |
| `task_vc_demo` | `vc_demo` | Runnable `cx.vc` demo (`task.rs`): `list`, `read`, `search`, `diff`, `log`, and in-memory `commit` |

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

All structs in `tine_std::host` (`SimFixture`, `SimVcFixture`, `SimVcRepo`, `AgentReplyRule`, `JudgeReplyRule`, `CommandCheckReplyRule`, `ExecReplyRule`, `SimTranscriptStats`) reject unknown fields via `#[serde(deny_unknown_fields)]` to catch schema typos early. Benchmark suite fixtures (`task_01`–`task_55`) additionally embed a top-level `"checker"` object parsed by `tine_dev::FixtureJsonEnvelope` (`StrictCheckerSpec`).

### Top-Level `SimFixture` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `id` | `string` | `""` | Fixture identifier |
| `category` | `string` | `""` | Benchmark/demo category (`fanout_audit`, `triage`, `collect_summarize`, `coordination`, `pure_compute`, `vc_demo`) |
| `prompt` | `string` | `""` | Human task description |
| `clock_seed` | `u64` | `1700000000000` | Initial virtual clock timestamp (epoch ms) |
| `rand_seed` | `u64` | `8388356651071860324` (`0x74696e6572616e64`) | Initial SplitMix64 PRNG seed |
| `agents` | `AgentReplyRule[]` | `[]` | Ordered match rules for `cx.agents.spawn`/`wait`/`join_*` |
| `judge` | `JudgeReplyRule[]` | `[]` | Ordered match rules for `cx.judge.{ask,judge,noul,choice,score}` |
| `check_command` | `CommandCheckReplyRule[]` | `[]` | Ordered match rules for `cx.judge.check_command` |
| `exec` | `ExecReplyRule[]` | `[]` | Ordered match rules for `cx.exec.{run,bash,exec}` |
| `transcript_initial` | `string` | `""` | Initial `cx.transcript` JSON turns payload |
| `transcript_accept_propose` | `bool` | `true` | Whether `cx.transcript.propose_edits` adopts updates (`"adopted"` vs `"unchanged"`) |
| `transcript_stats` | `SimTranscriptStats \| null` | `null` | Optional simulated `cx.transcript.stats` reply |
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
| `state_contains` | `string` | `""` | Substring matched against serialized `cx.judge` `input` (empty matches any input) |
| `question_contains` | `string` | `""` | Substring matched against each question prompt (empty matches any question) |
| `id_contains` | `string` | `""` | Substring matched against question `id` |
| `kind` | `string` | `""` | Question `type` filter (`noul`, `choice`, `score`; empty matches any) |
| `answer` | `bool` | `false` | Boolean verdict answer used when `answer_value` is `null` |
| `answer_value` | `JsonValue \| null` | `null` | Optional explicit JSON answer value (`string`, `f64`, `bool`, etc.) |
| `prob` | `f64 \| null` | `null` | Optional confidence probability |
| `calibrated` | `bool` | `true` | `JudgeAnswer.calibrated` / `JudgeResponse.calibrated` flag |
| `backend` | `string` | `""` | Reported judge backend identifier |
| `reason` | `string` | `""` | Optional verdict reason metadata |

#### `CommandCheckReplyRule`

| Field | Type | Default | Description |
|---|---|---|---|
| `cmd_contains` | `string` | `""` | Substring matched against `command` |
| `decision` | `string` | `"allow"` | `CommandCheckResult.decision` |
| `allowed` | `bool` | `true` | `CommandCheckResult.allowed` |
| `fast_path` | `bool` | `true` | `CommandCheckResult.fast_path` |
| `cached` | `bool` | `false` | `CommandCheckResult.cached` |
| `fail_closed` | `bool \| null` | `null` | Optional `CommandCheckResult.fail_closed` |
| `latency_us` | `u64` | `0` | `CommandCheckResult.latency_us` |
| `reason` | `JsonValue \| null` | `null` | Optional `CommandCheckResult.reason` |
| `metadata` | `CommandCheckMetadata \| null` | `null` | Optional `{ prompt_injection?: bool, parse_error?: bool }` |

#### `ExecReplyRule`

| Field | Type | Default | Description |
|---|---|---|---|
| `cmd_contains` | `string` | `""` | Substring matched against command string (empty matches any command) |
| `exit_code` | `i32` | `0` | Legacy fallback for `status` when `status` is `null` |
| `stdout` | `string` | `""` | Legacy fallback when `output` is `null` |
| `stderr` | `string` | `""` | Legacy fallback appended when `output` is `null` |
| `job_id` | `string` | `""` | `ExecResult.job_id` |
| `status` | `i32 \| null` | `null` | `ExecResult.status` (defaults to `exit_code`) |
| `duration_ms` | `u64 \| null` | `null` | `ExecResult.duration_ms` |
| `output` | `string \| null` | `null` | `ExecResult.output` (defaults to `stdout` / `stderr`) |
| `truncated` | `bool` | `false` | `ExecResult.truncated` |
| `out_file` | `string \| null` | `null` | Optional relative `ExecResult.out_file` |
| `files_changed` | `string[]` | `[]` | Relative paths in `ExecResult.files_changed` |

#### `SimTranscriptStats`

| Field | Type | Default | Description |
|---|---|---|---|
| `invalidated_tokens` | `u64` | `0` | `TranscriptStats.invalidated_tokens` |
| `preserved_prefix_tokens` | `u64` | `0` | `TranscriptStats.preserved_prefix_tokens` |
| `estimated_recache_microusd` | `u64` | `0` | `TranscriptStats.estimated_recache_microusd` |
| `stats` | `map<string, JsonValue>` | `{}` | Arbitrary metric map |
| `formatted` | `string` | `""` | Human-readable summary string |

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

Used by `tine_bench`, `tine_dev`, `tine_vm`, and `tine_oracle` via `FixtureJsonEnvelope` (`StrictCheckerSpec`, `#[serde(deny_unknown_fields)]`):

| Field | Type | Default | Description |
|---|---|---|---|
| `stdout_contains` | `string[]` | `[]` | Substrings required in program `stdout` |
| `stdout_not_contains` | `string[]` | `[]` | Substrings forbidden in program `stdout` |
| `work_files_exist` | `string[]` | `[]` | Relative paths required inside `cx.work` |
| `work_file_contains` | `map<string, string \| string[]>` | `{}` | Map of `cx.work` relative path -> required substring(s) |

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
