#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

logs=()
while IFS= read -r rel; do
  [ -n "$rel" ] && logs+=("$rel")
done < <(cd "$EH_REPO_DIR" && find ci_runs -maxdepth 1 -type f -name '*.log' | LC_ALL=C sort)

cats=()
spawn_indices=()
handles=()
for i in "${!logs[@]}"; do
  p="${logs[$i]}"
  if grep -Eq 'error\[E[0-9]+\]' "$EH_REPO_DIR/$p"; then
    cat="compile_error"
  elif grep -Eq '(timed out|exceeded deadline)' "$EH_REPO_DIR/$p"; then
    cat="timeout"
  elif grep -Eq 'assertion .* failed' "$EH_REPO_DIR/$p"; then
    cat="assertion_failure"
  else
    cat="flaky_infra"
  fi
  cats+=("$cat")
  if [ "$cat" = "assertion_failure" ] || [ "$cat" = "flaky_infra" ]; then
    handles+=("$("$EH_CLI" agents spawn --prompt "Diagnose $cat in $p" --budget 250000 --grant "repo:file:$p:ro")")
    spawn_indices+=("$i")
  fi
done

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/ci_triage.txt" "$reports_json" "${#logs[@]}" "${logs[@]}" "${cats[@]}" "${#spawn_indices[@]}" "${spawn_indices[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
n = int(sys.argv[3])
logs = sys.argv[4:4+n]
cats = sys.argv[4+n:4+2*n]
ns = int(sys.argv[4+2*n])
spawns = [int(x) for x in sys.argv[5+2*n:5+2*n+ns]]
notes = ["static classification"] * n
for idx, item in zip(spawns, reports):
    if item.get("ok"):
        notes[idx] = item["report"].get("summary", "")
lines = [f"{l} [{c}]: {note}" for l, c, note in zip(logs, cats, notes)]
with open(out_path, "w") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"runs={n} agents_invoked={ns}")
PY
