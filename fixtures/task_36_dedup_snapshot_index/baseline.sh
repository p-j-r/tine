#!/usr/bin/env bash
set -euo pipefail

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find snapshots -type f -name '*.json' | LC_ALL=C sort)

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" "${files[@]}" << 'PY'
import csv, hashlib, json, sys

def blake3_hex(data: bytes) -> str:
    IV = [0x6A09E667,0xBB67AE85,0x3C6EF372,0xA54FF53A,0x510E527F,0x9B05688C,0x1F83D9AB,0x5BE0CD19]
    PERM = [2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8]
    M = 0xFFFFFFFF
    def rotr(x, n): return ((x >> n) | (x << (32 - n))) & M
    def g(s, a, b, c, d, mx, my):
        s[a] = (s[a] + s[b] + mx) & M; s[d] = rotr(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & M;      s[b] = rotr(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b] + my) & M; s[d] = rotr(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & M;      s[b] = rotr(s[b] ^ s[c], 7)
    def compress(cv, blk, ctr, blen, flags):
        m = [int.from_bytes(blk[i*4:(i+1)*4], "little") for i in range(16)]
        s = list(cv[:8]) + IV[:4] + [ctr & M, (ctr >> 32) & M, blen, flags]
        for _ in range(7):
            g(s,0,4,8,12,m[0],m[1]); g(s,1,5,9,13,m[2],m[3]); g(s,2,6,10,14,m[4],m[5]); g(s,3,7,11,15,m[6],m[7])
            g(s,0,5,10,15,m[8],m[9]); g(s,1,6,11,12,m[10],m[11]); g(s,2,7,8,13,m[12],m[13]); g(s,3,4,9,14,m[14],m[15])
            m = [m[i] for i in PERM]
        for i in range(8):
            s[i] ^= s[i+8]; s[i+8] ^= cv[i]
        return s
    def parent_cv(left, right, flags):
        blk = b"".join(x.to_bytes(4, "little") for x in left + right)
        return compress(IV, blk, 0, 64, 4 | flags)[:8]
    n_chunks = max(1, (len(data) + 1023) // 1024)
    stack = []
    for c in range(n_chunks):
        chunk = data[c*1024:(c+1)*1024]
        cv = list(IV)
        nb = max(1, (len(chunk) + 63) // 64)
        for b in range(nb):
            seg = chunk[b*64:(b+1)*64]
            blk = seg.ljust(64, b"\x00")
            fl = (1 if b == 0 else 0) | (2 if b == nb - 1 else 0) | (8 if n_chunks == 1 and b == nb - 1 else 0)
            cv = compress(cv, blk, c, len(seg), fl)[:8]
        if n_chunks == 1:
            return b"".join(x.to_bytes(4, "little") for x in cv).hex()
        t = c + 1
        while (t & 1) == 0:
            cv = parent_cv(stack.pop(), cv, 0)
            t >>= 1
        stack.append(cv)
    while len(stack) > 1:
        r = stack.pop(); l = stack.pop()
        stack.append(parent_cv(l, r, 8 if not stack else 0))
    return b"".join(x.to_bytes(4, "little") for x in stack[0]).hex()

repo, work = sys.argv[1], sys.argv[2]
files = sys.argv[3:]
groups = {}
for p in files:
    canon = json.dumps(json.load(open(f"{repo}/{p}")), sort_keys=True, separators=(",", ":"))
    b = canon.encode()
    b3 = blake3_hex(b)
    sha = hashlib.sha256(b).hexdigest()
    if b3 not in groups:
        groups[b3] = {"sha": sha, "paths": [p]}
    else:
        groups[b3]["paths"].append(p)
csv_rows = [["blake3", "sha256", "first_path", "count"]]
items = []
for k in sorted(groups):
    g = groups[k]
    csv_rows.append([k, g["sha"], g["paths"][0], str(len(g["paths"]))])
    items.append({"blake3": k, "paths": g["paths"], "sha256": g["sha"]})
unique = len(groups)
dups = len(files) - unique
open(f"{work}/dedup_index.json", "w").write(json.dumps({"duplicates": dups, "groups": items, "unique": unique}, sort_keys=True, separators=(",", ":")) + "\n")
with open(f"{work}/unique_records.csv", "w", newline="") as fh:
    csv.writer(fh, lineterminator="\n").writerows(csv_rows)
print(f"snapshots={len(files)} unique={unique} duplicates={dups}")
PY
