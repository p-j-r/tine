#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

events=()
while IFS= read -r rel; do
  [ -n "$rel" ] && events+=("$rel")
done < <(cd "$EH_REPO_DIR" && find k8s_events -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

oom_total=0
urgent_pods=()
urgent_lims=()
urgent_restarts=()
handles=()
for p in "${events[@]}"; do
  reason="$(jq -r '.reason // ""' "$EH_REPO_DIR/$p")"
  if [ "$reason" = "OOMKilled" ]; then
    oom_total=$((oom_total + 1))
    pod="$(jq -r '.pod' "$EH_REPO_DIR/$p")"
    restarts="$(jq -r '.restarts // 0' "$EH_REPO_DIR/$p")"
    lim="$(jq -r --arg pod "$pod" '.[$pod] // "unknown"' "$EH_REPO_DIR/pod_limits/limits.json")"
    if [ "$restarts" -ge 3 ]; then
      handles+=("$("$EH_CLI" agents spawn --prompt "Right-size OOMKilled pod $pod currently at $lim ($restarts restarts)" --budget 200000)")
      urgent_pods+=("$pod")
      urgent_lims+=("$lim")
      urgent_restarts+=("$restarts")
    fi
  fi
done

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/oom_triage.txt" "$reports_json" "$oom_total" "${#urgent_pods[@]}" "${urgent_pods[@]}" "${urgent_lims[@]}" "${urgent_restarts[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
oom_total = int(sys.argv[3])
n = int(sys.argv[4])
pods = sys.argv[5:5+n]
lims = sys.argv[5+n:5+2*n]
restarts = sys.argv[5+2*n:5+3*n]
lines = []
for pod, lim, rst, item in zip(pods, lims, restarts, reports):
    if item.get("ok"):
        lines.append(f"URGENT {pod} (limit={lim} restarts={rst}): {item['report'].get('summary', '')}")
with open(out_path, "w") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"oom_pods={oom_total} urgent={n}")
PY
