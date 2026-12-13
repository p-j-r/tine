#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/sieve_report.json" << 'PY'
import json, sys
repo, out_path = sys.argv[1], sys.argv[2]
params = json.load(open(f"{repo}/config/sieve_params.json"))
tag = open(f"{repo}/config/tag.txt").read().strip()
limit, mod, win = int(params["limit"]), int(params["modulus"]), int(params["window"])
is_p = bytearray([1]) * (limit + 1)
is_p[0] = is_p[1] = 0
p = 2
while p * p <= limit:
    if is_p[p]:
        is_p[p*p:limit+1:p] = bytearray([0]) * (((limit - p*p) // p) + 1)
    p += 1
primes = [i for i in range(2, limit + 1) if is_p[i]]
twins = sum(1 for i in range(1, len(primes)) if primes[i] - primes[i - 1] == 2)
acc = 0
if len(primes) >= win and win > 0:
    wsum = sum(primes[:win])
    acc = (acc * 131 + (wsum % mod)) % mod
    for i in range(win, len(primes)):
        wsum += primes[i] - primes[i - win]
        acc = (acc * 131 + (wsum % mod)) % mod
open(out_path, "w").write(json.dumps({"checksum": acc, "primes": len(primes), "tag": tag, "twin_primes": twins}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"primes={len(primes)} twin_primes={twins} checksum={acc}")
PY
