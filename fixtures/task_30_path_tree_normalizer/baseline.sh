#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" << 'PY'
import csv, json, os, posixpath, re, sys
repo, work = sys.argv[1], sys.argv[2]
pattern = json.load(open(f"{repo}/rules.json")).get("pattern", "**/*")

def norm_rel(p):
    if "\x00" in p or p.startswith("/"):
        raise ValueError("abs")
    parts = []
    for seg in p.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                raise ValueError("escape")
            parts.pop()
        else:
            parts.append(seg)
    return ".".join([]) if not parts else "/".join(parts)

def glob_match(pat, p):
    rx = "^"
    i = 0
    while i < len(pat):
        if pat[i:i+3] == "**/":
            rx += "(?:.*/)?"; i += 3
        elif pat[i:i+2] == "**":
            rx += ".*"; i += 2
        elif pat[i] == "*":
            rx += ".*"; i += 1
        elif pat[i] == "?":
            rx += "."; i += 1
        else:
            rx += re.escape(pat[i]); i += 1
    return re.match(rx + "$", p) is not None

valid = set()
rejected = []
for line in open(f"{repo}/raw_paths.txt"):
    t = line.strip()
    if not t:
        continue
    try:
        valid.add(norm_rel(t))
    except ValueError:
        rejected.append(t)

rows = [["path", "parent", "stem", "ext", "matches_pattern"]]
matched = 0
for p in sorted(valid):
    parent = posixpath.dirname(p) or "."
    base = posixpath.basename(p)
    stem, ext = os.path.splitext(base)
    ext = ext.lstrip(".")
    m = glob_match(pattern, p)
    if m:
        matched += 1
    rows.append([p, parent, stem, ext, "true" if m else "false"])
with open(f"{work}/clean_paths.csv", "w", newline="") as fh:
    csv.writer(fh, lineterminator="\n").writerows(rows)
with open(f"{work}/rejected_paths.txt", "w") as fh:
    fh.write("\n".join(rejected) + ("\n" if rejected else ""))
print(f"valid={len(valid)} rejected={len(rejected)} matched={matched}")
PY
