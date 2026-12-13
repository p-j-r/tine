#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

workers=()
while IFS= read -r rel; do
  [ -n "$rel" ] && workers+=("$rel")
done < <(cd "$EH_REPO_DIR" && find workers -maxdepth 1 -type f -name '*.rs' | LC_ALL=C sort)

handles=()
for w in "${workers[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit $w for PII or token logging" --budget 300000 --grant "repo:file:$w:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/pii_findings.txt" "$reports_json" "${workers[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
workers = sys.argv[3:]
leaks = 0
by_kind = {}
lines = []
for w, item in zip(workers, reports):
    if item.get("ok") and item["report"].get("found"):
        rep = item["report"]
        leaks += 1
        kind = (rep.get("data") or {}).get("kind") or "unknown"
        by_kind[kind] = by_kind.get(kind, 0) + 1
        lines.append(f"LEAK {w} [{kind}]: {rep.get('summary', '')}")
for k in sorted(by_kind):
    lines.append(f"COUNT {k}={by_kind[k]}")
with open(out_path, "w") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"workers={len(workers)} leaks={leaks}")
PY
