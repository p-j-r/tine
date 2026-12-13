#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

prep="$(python3 - "$EH_REPO_DIR/dlq/messages.jsonl" "$EH_REPO_DIR/dlq/retry_policy.json" << 'PY'
import json, sys
retryable = set(json.load(open(sys.argv[2])).get("retryable", []))
counts = {}
total = 0
with open(sys.argv[1]) as fh:
    for line in fh:
        t = line.strip()
        if not t:
            continue
        code = json.loads(t).get("error_code", "UNKNOWN")
        counts[code] = counts.get(code, 0) + 1
        total += 1
poison = [c for c in sorted(counts) if c not in retryable]
print(json.dumps({"counts": counts, "poison": poison, "total": total}))
PY
)"

handles=()
while IFS= read -r code; do
  [ -z "$code" ] && continue
  cnt="$(printf '%s' "$prep" | jq -r --arg c "$code" '.counts[$c]')"
  handles+=("$("$EH_CLI" agents spawn --prompt "Triage poison-pill DLQ error_code $code (count=$cnt)" --budget 200000)")
done < <(printf '%s' "$prep" | jq -r '.poison[]')

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/dlq_triage.json" "$prep" "$reports_json" << 'PY'
import json, sys
out_path = sys.argv[1]
prep = json.loads(sys.argv[2])
reports = json.loads(sys.argv[3])
poison = []
for code, item in zip(prep["poison"], reports):
    if item.get("ok"):
        rep = item["report"]
        poison.append({
            "action": (rep.get("data") or {}).get("action"),
            "count": prep["counts"][code],
            "error_code": code,
            "summary": rep.get("summary", ""),
        })
root = {"counts": prep["counts"], "poison_pills": poison}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"messages={prep['total']} poison_groups={len(prep['poison'])}")
PY
