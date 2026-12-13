#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/merged_env.json" << 'PY'
import csv, hashlib, json, re, sys
repo, out_path = sys.argv[1], sys.argv[2]
rx = re.compile(r"^[A-Z][A-Z0-9_]*$")
merged = {}
invalid = 0
with open(f"{repo}/env/defaults.csv", newline="") as fh:
    for r in csv.DictReader(fh):
        k, v = r["key"], r["value"]
        if rx.match(k): merged[k] = v
        else: invalid += 1
for k, v in json.load(open(f"{repo}/overrides/prod.json")).items():
    if rx.match(k): merged[k] = str(v)
    else: invalid += 1
fp = hashlib.sha256(json.dumps(merged, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
open(out_path, "w").write(json.dumps({"env": merged, "invalid": invalid, "sha256": fp}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"keys={len(merged)} invalid={invalid} sha256_prefix={fp[:12]}")
PY
