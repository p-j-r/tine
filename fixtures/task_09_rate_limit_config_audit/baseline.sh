#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

configs=()
while IFS= read -r rel; do
  [ -n "$rel" ] && configs+=("$rel")
done < <(cd "$EH_REPO_DIR" && find services -maxdepth 1 -type f -name '*.toml' | LC_ALL=C sort)

handles=()
for c in "${configs[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit rate limits in $c" --budget 250000 --grant "repo:file:$c:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/gateway_audit.json" "$reports_json" "${configs[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
configs = sys.argv[3:]
flagged = 0
services = []
for c, item in zip(configs, reports):
    if item.get("ok"):
        rep = item["report"]
        if rep.get("found"):
            flagged += 1
        services.append({
            "flagged": bool(rep.get("found")),
            "rpm": (rep.get("data") or {}).get("rpm"),
            "service": c,
            "summary": rep.get("summary", ""),
        })
root = {"flagged": flagged, "services": services}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"services_flagged={flagged}/{len(configs)}")
PY
