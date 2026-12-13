#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/chain_audit.json" << 'PY'
import hashlib, json, sys
repo, out_path = sys.argv[1], sys.argv[2]
cdoc = json.load(open(f"{repo}/chain/blocks.json"))
pdoc = json.load(open(f"{repo}/chain/policy.json"))
cur = cdoc["seed"]
rounds = int(cdoc["rounds"])
pow_prefix = pdoc["pow_prefix"]
all_valid = True
for b in cdoc["blocks"]:
    payload, exp = b["payload"], b["expected_hash"]
    for r in range(rounds):
        cur = hashlib.sha256(f"{cur}:{payload}:{r}".encode()).hexdigest()
    if cur != exp:
        all_valid = False
nonce = 0
while nonce < 1000000:
    if hashlib.sha256(f"{cur}:{nonce}".encode()).hexdigest().startswith(pow_prefix):
        break
    nonce += 1
open(out_path, "w").write(json.dumps({"all_valid": all_valid, "pow_nonce": nonce, "tip_hash": cur}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"valid={'true' if all_valid else 'false'} pow_nonce={nonce} tip_prefix={cur[:12]}")
PY
