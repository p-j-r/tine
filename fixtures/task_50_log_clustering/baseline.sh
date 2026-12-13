#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/log_clusters.json" << 'PY'
import json, re, sys
repo, out_path = sys.argv[1], sys.argv[2]
jpct = int(json.load(open(f"{repo}/logs/config.json")).get("jaccard_pct", 70))
lines = [l.strip() for l in open(f"{repo}/logs/events.log") if l.strip()]

def norm_atom(s):
    if s.startswith("0x") and len(s) > 2 and re.fullmatch(r"[0-9a-fA-F]+", s[2:]):
        return "<HEX>"
    core = s[:-2] if s.endswith("ms") else s
    if core and core.isdigit():
        return "<NUM>ms" if s.endswith("ms") else "<NUM>"
    return s

def norm_tok(t):
    if "=" in t:
        k, v = t.split("=", 1)
        return f"{k}={norm_atom(v)}"
    return norm_atom(t)

protos, tmpls, counts = [], [], []
for line in lines:
    toks = [norm_tok(t) for t in line.split()]
    uniq = list(dict.fromkeys(toks))
    matched = -1
    for i, p in enumerate(protos):
        common = sum(1 for t in uniq if t in p)
        ulen = len(uniq) + len(p) - common
        if ulen > 0 and common * 100 >= jpct * ulen:
            matched = i
            break
    if matched >= 0:
        counts[matched] += 1
    else:
        tmpls.append(" ".join(toks))
        protos.append(uniq)
        counts.append(1)

out = sorted(zip(tmpls, counts), key=lambda x: (-x[1], x[0]))
arr = [{"count": c, "template": t} for t, c in out]
open(out_path, "w").write(json.dumps({"clusters": arr, "total_lines": len(lines)}, sort_keys=True, separators=(",", ":")) + "\n")
top_c = out[0][1] if out else 0
print(f"lines={len(lines)} clusters={len(out)} top_count={top_c}")
PY
