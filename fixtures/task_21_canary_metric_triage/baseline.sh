#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find metrics -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

regressed=()
handles=()
for p in "${files[@]}"; do
  svc="$(jq -r '.service' "$EH_REPO_DIR/$p")"
  is_reg="$(jq '(.canary_p99_ms * 100 > .baseline_p99_ms * 125) or (.canary_err_bps > .baseline_err_bps + 50)' "$EH_REPO_DIR/$p")"
  if [ "$is_reg" = "true" ]; then
    handles+=("$("$EH_CLI" agents spawn --prompt "Triage canary regression in $svc" --budget 250000 --grant "repo:file:$p:ro")")
    regressed+=("$svc")
  fi
done

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/canary_decision.json" "$reports_json" "${regressed[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
regressed = sys.argv[3:]
details = []
for svc, item in zip(regressed, reports):
    if item.get("ok"):
        rep = item["report"]
        details.append({
            "cause": (rep.get("data") or {}).get("cause"),
            "service": svc,
            "summary": rep.get("summary", ""),
        })
decision = "promote" if not regressed else "rollback"
root = {"decision": decision, "regressions": details}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"decision={decision} regressions={len(regressed)}")
PY
