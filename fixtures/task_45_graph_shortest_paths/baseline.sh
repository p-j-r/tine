#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/graph_paths.json" << 'PY'
import csv, json, sys
repo, out_path = sys.argv[1], sys.argv[2]
edges = [(r["src"], r["dst"], int(r["weight"])) for r in csv.DictReader(open(f"{repo}/graph/edges.csv"))]
queries = [(r["src"], r["dst"]) for r in csv.DictReader(open(f"{repo}/graph/queries.csv"))]
nodes = sorted({u for u, v, _ in edges} | {v for u, v, _ in edges} | {u for u, v in queries} | {v for u, v in queries})
idx = {n: i for i, n in enumerate(nodes)}
n = len(nodes)
INF = 10**12
dist = [[0 if i == j else INF for j in range(n)] for i in range(n)]
for u, v, w in edges:
    iu, iv = idx[u], idx[v]
    if w < dist[iu][iv]:
        dist[iu][iv] = w
for _ in range(10):
    for k in range(n):
        for i in range(n):
            dik = dist[i][k]
            if dik >= INF: continue
            for j in range(n):
                cand = dik + dist[k][j]
                if cand < dist[i][j]:
                    dist[i][j] = cand
answers = []
reachable = sum_dist = 0
for u, v in queries:
    d = dist[idx[u]][idx[v]]
    ans = -1 if d >= INF else d
    if ans >= 0:
        reachable += 1
        sum_dist += ans
    answers.append({"distance": ans, "dst": v, "src": u})
open(out_path, "w").write(json.dumps({"answers": answers, "reachable": reachable, "sum_dist": sum_dist}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"queries={len(answers)} reachable={reachable} sum_dist={sum_dist}")
PY
