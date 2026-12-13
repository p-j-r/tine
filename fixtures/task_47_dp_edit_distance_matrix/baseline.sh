#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/alignment_scores.csv" << 'PY'
import csv, sys
repo, out_path = sys.argv[1], sys.argv[2]
targets = [l.strip() for l in open(f"{repo}/corpus/targets.txt") if l.strip()]
candidates = [l.strip() for l in open(f"{repo}/corpus/candidates.txt") if l.strip()]

def lev(a, b):
    n, m = len(a), len(b)
    prev = list(range(m + 1))
    for i in range(1, n + 1):
        curr = [i] + [0] * m
        ai = a[i - 1]
        for j in range(1, m + 1):
            cost = 0 if ai == b[j - 1] else 1
            curr[j] = min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
        prev = curr
    return prev[m]

rows = [["target", "best_candidate", "distance"]]
total = 0
for t in targets:
    best_c, best_d = "", 10**9
    for c in candidates:
        d = lev(t, c)
        if d < best_d or (d == best_d and c < best_c):
            best_d, best_c = d, c
    total += best_d
    rows.append([t, best_c, str(best_d)])
with open(out_path, "w", newline="") as fh:
    csv.writer(fh, lineterminator="\n").writerows(rows)
print(f"targets={len(targets)} total_dist={total}")
PY
