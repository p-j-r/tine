#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" << 'PY'
import csv, json, sys
repo, work = sys.argv[1], sys.argv[2]
users = [(r["user_id"], r["tier"], int(r["base_score"])) for r in csv.DictReader(open(f"{repo}/data/users.csv"))]
events = [(e["segment"], int(e["weight"])) for e in json.load(open(f"{repo}/data/events.json"))]
scores = []
for _, tier, base in users:
    s = base + sum(w * 3 if seg == tier else w for seg, w in events)
    scores.append(s)
n = len(scores)
for step in range(25):
    prev = list(scores)
    for i in range(n):
        scores[i] += prev[(i + step + 1) % n] % 11
ranked = [(uid, tier, scores[i]) for i, (uid, tier, _) in enumerate(users)]
ranked.sort(key=lambda x: (-x[2], x[0]))
with open(f"{work}/ranked_users.csv", "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["user_id", "tier", "score"])
    for u, t, s in ranked:
        w.writerow([u, t, str(s)])
top5 = [{"score": s, "tier": t, "user_id": u} for u, t, s in ranked[:5]]
open(f"{work}/top_5.json", "w").write(json.dumps({"top_5": top5}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"users={len(ranked)} top_user={ranked[0][0]} top_score={ranked[0][2]}")
PY
