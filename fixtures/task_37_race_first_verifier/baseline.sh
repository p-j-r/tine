#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

names=()
while IFS= read -r n; do
  [ -n "$n" ] && names+=("$n")
done < <(cd "$EH_REPO_DIR/mirrors" && find . -maxdepth 1 -type f | sed 's|^\./||' | LC_ALL=C sort)

handles=()
for n in "${names[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Verify mirror $n" --budget 200000 --grant "repo:file:mirrors/$n:ro")")
done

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

python3 - "$EH_WORK_DIR/race_result.json" "$any_json" "$rest_json" << 'PY'
import json, sys
out_path = sys.argv[1]
any_res = json.loads(sys.argv[2])
rest = json.loads(sys.argv[3])
first_rep = any_res["report"]
total_ok = 1 if first_rep.get("ok", True) else 0
summaries = [first_rep.get("summary", "")]
for item in rest:
    if item.get("ok"):
        r = item["report"]
        if r.get("ok", True):
            total_ok += 1
        summaries.append(r.get("summary", ""))
root = {
    "first_index": any_res["index"],
    "first_summary": first_rep.get("summary", ""),
    "summaries": summaries,
    "total_ok": total_ok,
}
open(out_path, "w").write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"first={root['first_summary']} total_ok={total_ok}")
PY
