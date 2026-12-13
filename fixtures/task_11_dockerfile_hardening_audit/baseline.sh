#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find containers -mindepth 2 -maxdepth 2 -type f -name 'Dockerfile' | LC_ALL=C sort)

handles=()
for f in "${files[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit Dockerfile hardening for $f" --budget 300000 --grant "repo:file:$f:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/container_audit.json" "$reports_json" "${files[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
files = sys.argv[3:]
flagged = 0
total_failed = 0
items = []
for f, item in zip(files, reports):
    if item.get("ok"):
        rep = item["report"]
        if rep.get("found"):
            flagged += 1
        failed = int((rep.get("data") or {}).get("checks_failed") or 0)
        total_failed += failed
        items.append({
            "checks_failed": failed,
            "file": f,
            "flagged": bool(rep.get("found")),
            "summary": rep.get("summary", ""),
        })
root = {"containers": items, "total_failed_checks": total_failed}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"dockerfiles_flagged={flagged} of {len(files)}")
PY
