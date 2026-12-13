#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find issues -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

handles=()
pending_indices=()
for i in "${!files[@]}"; do
  p="${files[$i]}"
  label_len="$(jq '.labels | length' "$EH_REPO_DIR/$p")"
  if [ "$label_len" -eq 0 ]; then
    id="$(jq -r '.id' "$EH_REPO_DIR/$p")"
    title="$(jq -r '.title // ""' "$EH_REPO_DIR/$p")"
    handles+=("$("$EH_CLI" agents spawn --prompt "Classify unlabeled issue $id: $title" --budget 200000 --grant "repo:file:$p:ro")")
    pending_indices+=("$i")
  fi
done

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/triaged_issues.csv" "$reports_json" "${#files[@]}" "${files[@]}" "${#pending_indices[@]}" "${pending_indices[@]}" << 'PY'
import csv, json, sys
repo = sys.argv[1]
out_path = sys.argv[2]
reports = json.loads(sys.argv[3])
nf = int(sys.argv[4])
files = sys.argv[5:5+nf]
np = int(sys.argv[5+nf])
pending = [int(x) for x in sys.argv[6+nf:6+nf+np]]

rows = []
for f in files:
    doc = json.load(open(f"{repo}/{f}"))
    if not doc.get("labels"):
        rows.append([doc["id"], "", ""])
    else:
        rows.append([doc["id"], doc.get("component", "general"), doc.get("priority", "p2")])

for ridx, item in zip(pending, reports):
    if item.get("ok"):
        d = item["report"].get("data") or {}
        rows[ridx][1] = d.get("component", "general")
        rows[ridx][2] = d.get("priority", "p2")

p0 = sum(1 for r in rows if r[2] == "p0")
with open(out_path, "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["id", "component", "priority"])
    w.writerows(rows)
print(f"triaged={len(rows)} p0={p0}")
PY
