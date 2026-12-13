#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

id="$("$EH_CLI" agents spawn --prompt "Draft rollout plan from spec/requirements.txt" --budget 400000 --grant "repo:file:spec/requirements.txt:ro")"
constraints="$(cat "$EH_REPO_DIR/spec/constraints.txt")"
"$EH_CLI" agents send --id "$id" --message "Apply constraints:
$constraints"
rep_json="$("$EH_CLI" agents wait --id "$id")"
status="$(printf '%s' "$rep_json" | jq -r '.status')"
ok="$(printf '%s' "$rep_json" | jq -r '.ok')"
summary="$(printf '%s' "$rep_json" | jq -r '.summary')"
text="$(printf '%s' "$rep_json" | jq -r '.text')"
printf 'status=%s
summary=%s
text=%s
' "$status" "$summary" "$text" > "$EH_WORK_DIR/steered_result.txt"
printf 'status=%s ok=%s
' "$status" "$ok"
