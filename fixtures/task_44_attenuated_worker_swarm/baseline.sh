#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

names=()
while IFS= read -r n; do
  [ -n "$n" ] && names+=("$n")
done < <(cd "$EH_REPO_DIR/modules" && find . -maxdepth 1 -type f | sed 's|^\./||' | LC_ALL=C sort)

handles=()
for n in "${names[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Inspect module $n" --budget 250000 --grant "repo:file:modules/$n:ro")")
done
if [ "${#handles[@]}" -gt 0 ]; then
  "$EH_CLI" agents send --id "${handles[0]}" --message "prioritize deterministic bounds"
fi

any_json="$("$EH_CLI" agents join_any "${handles[@]}")"
rem_ids=()
while IFS= read -r rid; do
  [ -n "$rid" ] && rem_ids+=("$rid")
done < <(printf '%s' "$any_json" | jq -r '.remaining[]')

if [ "${#rem_ids[@]}" -gt 0 ]; then
  rest_json="$("$EH_CLI" agents join_all "${rem_ids[@]}")"
else
  rest_json="[]"
fi

cur_tx="$("$EH_CLI" transcript read)"
epoch="$(printf '%s' "$cur_tx" | jq -r '(.epoch // 0) + 1')"
ts="$("$EH_CLI" clock now)"
prop_json="$(printf '{"epoch":%s,"updated_at":%s}' "$epoch" "$ts")"
accepted="$("$EH_CLI" transcript propose --json "$prop_json")"

python3 - "$EH_WORK_DIR/swarm_coordination.json" "${#handles[@]}" "$accepted" "$ts" "$any_json" "$rest_json" << 'PY'
import json, sys
out_path, total, acc_s, ts = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
any_res = json.loads(sys.argv[5])
rest = json.loads(sys.argv[6])
acc = (acc_s.strip() == "true")
summaries = [any_res["report"].get("summary", "")]
for item in rest:
    if item.get("ok"):
        summaries.append(item["report"].get("summary", ""))
root = {"proposal_accepted": acc, "summaries": summaries, "timestamp_ms": ts, "workers": total}
open(out_path, "w").write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"workers={total} proposal_accepted={'true' if acc else 'false'}")
PY
