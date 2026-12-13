#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find tickets -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

handles=()
escalate_idx=()
for i in "${!files[@]}"; do
  p="${files[$i]}"
  cat="$(jq -r '.category // "feature"' "$EH_REPO_DIR/$p")"
  if [ "$cat" = "outage" ]; then
    tid="$(jq -r '.ticket_id' "$EH_REPO_DIR/$p")"
    handles+=("$("$EH_CLI" agents spawn --prompt "Escalate outage ticket $tid" --budget 200000 --grant "repo:file:$p:ro")")
    escalate_idx+=("$i")
  fi
done

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/ticket_queue.csv" "$reports_json" "${#files[@]}" "${files[@]}" "${#escalate_idx[@]}" "${escalate_idx[@]}" << 'PY'
import csv, json, sys
repo = sys.argv[1]
out_path = sys.argv[2]
reports = json.loads(sys.argv[3])
nf = int(sys.argv[4])
files = sys.argv[5:5+nf]
ne = int(sys.argv[5+nf])
esc = [int(x) for x in sys.argv[6+nf:6+nf+ne]]
sla_map = {"outage": 1, "auth": 4, "billing": 12}

rows = []
for f in files:
    doc = json.load(open(f"{repo}/{f}"))
    cat = doc.get("category", "feature")
    rows.append([sla_map.get(cat, 48), doc["ticket_id"], cat, "standard-queue"])

for idx, item in zip(esc, reports):
    if item.get("ok"):
        rows[idx][3] = item["report"].get("summary", "")

rows.sort(key=lambda r: (r[0], r[1]))
with open(out_path, "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["ticket_id", "category", "sla_hours", "escalation_note"])
    for sla, tid, cat, note in rows:
        w.writerow([tid, cat, str(sla), note])
print(f"tickets={len(rows)} escalated={ne}")
PY
