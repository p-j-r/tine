#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && { find config -type f 2>/dev/null; find src -type f 2>/dev/null; } | LC_ALL=C sort -u)

handles=()
for f in "${files[@]}"; do
  id="$("$EH_CLI" agents spawn --prompt "Scan $f for hardcoded secrets" --budget 300000 --grant "repo:file:$f:ro")"
  handles+=("$id")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/findings.json" "$reports_json" "${files[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
files = sys.argv[3:]
findings = []
for f, item in zip(files, reports):
    if item.get("ok") and item["report"].get("found"):
        rep = item["report"]
        findings.append({
            "file": f,
            "severity": (rep.get("data") or {}).get("severity"),
            "summary": rep.get("summary", ""),
        })
out = {
    "findings": findings,
    "flagged_count": len(findings),
    "total_scanned": len(files),
}
with open(out_path, "w") as fh:
    fh.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
print(f"flagged={len(findings)} total={len(files)}")
PY
