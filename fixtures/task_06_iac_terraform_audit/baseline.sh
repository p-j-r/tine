#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

tf_files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && tf_files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find infra -maxdepth 1 -type f -name '*.tf' | LC_ALL=C sort)

handles=()
for f in "${tf_files[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit Terraform policy in $f" --budget 300000 --grant "repo:file:$f:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/iac_findings.json" "$reports_json" "${tf_files[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
files = sys.argv[3:]
violations = []
for f, item in zip(files, reports):
    if item.get("ok") and item["report"].get("found"):
        rep = item["report"]
        violations.append({
            "file": f,
            "rule": (rep.get("data") or {}).get("rule"),
            "summary": rep.get("summary", ""),
        })
root = {"scanned": len(files), "violations": violations}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"tf_files={len(files)} violations={len(violations)}")
PY
