#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

attempts=1
res_json="$("$EH_CLI" exec run --cmd "cargo test --attempt 1" --timeout 30)"
exit_code="$(printf '%s' "$res_json" | jq -r '.exit_code')"
fix_summary="none"
if [ "$exit_code" -ne 0 ]; then
  stderr_msg="$(printf '%s' "$res_json" | jq -r '.stderr')"
  id="$("$EH_CLI" agents spawn --prompt "Fix failing test in src/parser.rs: $stderr_msg" --budget 500000 --grant "repo:file:src/parser.rs:ro")"
  rep_json="$("$EH_CLI" agents wait --id "$id")"
  fix_summary="$(printf '%s' "$rep_json" | jq -r '.summary')"
  attempts=$((attempts + 1))
  res_json="$("$EH_CLI" exec run --cmd "cargo test --attempt 2" --timeout 30)"
  exit_code="$(printf '%s' "$res_json" | jq -r '.exit_code')"
fi

stdout_msg="$(printf '%s' "$res_json" | jq -r '.stdout')"
state="exit_code=${exit_code} stdout=${stdout_msg} fix=${fix_summary}"
verdicts_json="$("$EH_CLI" judge ask --state "$state" --question "Is the branch ready to merge?")"

python3 - "$EH_WORK_DIR/ci_retry_report.json" "$attempts" "$exit_code" "$fix_summary" "$verdicts_json" << 'PY'
import json, sys
out_path, attempts, exit_code, fix_summary, vjson = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], json.loads(sys.argv[5])
verdicts = vjson.get("verdicts", [])
judge_ready = bool(verdicts) and all(v.get("answer") for v in verdicts)
passed = (exit_code == 0) and judge_ready
root = {
    "attempts": attempts,
    "fix_summary": fix_summary,
    "judge_ready": judge_ready,
    "passed": (exit_code == 0),
}
open(out_path, "w").write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"attempts={attempts} passed={'true' if passed else 'false'}")
PY
