#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" << 'PY'
import csv, json, posixpath, re, sys
repo, work = sys.argv[1], sys.argv[2]
min_pct = int(json.load(open(f"{repo}/modules/meta.json")).get("min_pct", 80))
dirs = {}
with open(f"{repo}/coverage/report.csv", newline="") as fh:
    for r in csv.DictReader(fh):
        f = r["file"]
        if not (f.startswith("src/") and f.endswith(".rs")):
            continue
        d = posixpath.dirname(f) or "."
        c, t = int(r["covered"]), int(r["total"])
        cur = dirs.get(d, [0, 0])
        dirs[d] = [cur[0] + c, cur[1] + t]
csv_rows = [["dir", "covered", "total", "pct"]]
low = []
for d in sorted(dirs):
    c, t = dirs[d]
    pct = (c * 100) // t if t > 0 else 0
    csv_rows.append([d, str(c), str(t), str(pct)])
    if pct < min_pct:
        low.append(d)
with open(f"{work}/coverage_summary.csv", "w", newline="") as fh:
    csv.writer(fh, lineterminator="\n").writerows(csv_rows)
with open(f"{work}/low_coverage.json", "w") as fh:
    fh.write(json.dumps({"below_threshold": low, "threshold": min_pct}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"dirs={len(dirs)} below_80={len(low)}")
PY
