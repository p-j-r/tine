#!/usr/bin/env bash
set -euo pipefail

patches=()
while IFS= read -r rel; do
  [ -n "$rel" ] && patches+=("$rel")
done < <(cd "$EH_REPO_DIR" && find patches -maxdepth 1 -type f -name '*.patch' | LC_ALL=C sort)

mkdir -p "$EH_WORK_DIR/patched"
python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" "${patches[@]}" << 'PY'
import hashlib, json, os, re, sys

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

def apply_unified(base_text, patch_text):
    lines = base_text.splitlines()
    trailing = base_text.endswith("\n")
    plines = patch_text.splitlines()
    i = 0
    offset = 0
    while i < len(plines):
        line = plines[i]
        if not line.startswith("@@"):
            i += 1
            continue
        start = int(re.match(r"^@@ -(\d+)", line).group(1))
        cursor = max(0, start - 1 + offset)
        i += 1
        while i < len(plines) and not plines[i].startswith("@@"):
            hl = plines[i]
            if hl.startswith(" "):
                cursor += 1
            elif hl.startswith("-"):
                del lines[cursor]
                offset -= 1
            elif hl.startswith("+"):
                lines.insert(cursor, hl[1:])
                cursor += 1
                offset += 1
            i += 1
    out = "\n".join(lines)
    if (trailing or lines) and (base_text or out):
        out += "\n"
    return out

receipts = []
for pp in sys.argv[3:]:
    stem = os.path.splitext(os.path.basename(pp))[0]
    base = open(f"{repo}/src/{stem}.txt").read()
    patch = open(f"{repo}/{pp}").read()
    patched = apply_unified(base, patch)
    out_rel = f"patched/{stem}.txt"
    open(f"{work}/{out_rel}", "w").write(patched)
    b = patched.encode()
    receipts.append({"blake3": blake3_hex(b), "file": out_rel, "sha256": hashlib.sha256(b).hexdigest()})
open(f"{work}/bundle_receipt.json", "w").write(json.dumps({"files": receipts}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"patched={len(receipts)}")
PY
