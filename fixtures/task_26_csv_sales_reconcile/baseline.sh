#!/usr/bin/env bash
set -euo pipefail

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find sales -maxdepth 1 -type f -name '*.csv' | LC_ALL=C sort)

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" "${files[@]}" << 'PY'
import csv, json, sys
repo, work = sys.argv[1], sys.argv[2]
totals = {}
anomalies = 0
grand = 0
for f in sys.argv[3:]:
    with open(f"{repo}/{f}", newline="") as fh:
        for row in csv.DictReader(fh):
            sku = row["sku"]
            qty = int(row["qty"])
            unit = int(row["unit_cents"])
            if qty < 0:
                anomalies += 1
            delta = qty * unit
            grand += delta
            cur = totals.get(sku, [0, 0])
            totals[sku] = [cur[0] + qty, cur[1] + delta]
out_rows = [["sku", "total_qty", "total_cents"]]
for sku in sorted(totals):
    q, c = totals[sku]
    out_rows.append([sku, str(q), str(c)])
with open(f"{work}/reconciled.csv", "w", newline="") as fh:
    csv.writer(fh, lineterminator="\n").writerows(out_rows)
with open(f"{work}/reconcile_summary.json", "w") as fh:
    fh.write(json.dumps({"anomalies": anomalies, "skus": len(totals), "total_cents": grand}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"skus={len(totals)} anomalies={anomalies} total_cents={grand}")
PY
