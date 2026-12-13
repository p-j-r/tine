#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

manifests=()
while IFS= read -r rel; do
  [ -n "$rel" ] && manifests+=("$rel")
done < <(cd "$EH_REPO_DIR" && find deploy -maxdepth 1 -type f -name '*.yaml' | LC_ALL=C sort)

handles=()
for m in "${manifests[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit k8s manifest $m" --budget 350000 --grant "repo:file:$m:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/k8s_audit.json" "$reports_json" "${manifests[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
manifests = sys.argv[3:]
flagged = 0
total_issues = 0
entries = []
for m, item in zip(manifests, reports):
    if item.get("ok"):
        rep = item["report"]
        if rep.get("found"):
            flagged += 1
        issues = (rep.get("data") or {}).get("issues") or []
        total_issues += len(issues)
        entries.append({
            "found": bool(rep.get("found")),
            "issues": issues,
            "manifest": m,
            "summary": rep.get("summary", ""),
        })
root = {"entries": entries, "flagged": flagged, "total_issues": total_issues}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"manifests={len(manifests)} flagged={flagged} total_issues={total_issues}")
PY
