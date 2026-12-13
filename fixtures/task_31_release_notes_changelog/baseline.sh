#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/RELEASE_NOTES.md" << 'PY'
import difflib, json, re, sys
repo, out_path = sys.argv[1], sys.argv[2]
commits = json.load(open(f"{repo}/commits/log.json"))
rx = re.compile(r"^(feat|fix|perf)\(([^)]+)\):\s+(.+)\s+\(#(\d+)\)$")
feats, fixes = [], []
for c in commits:
    m = rx.match(c.get("message", ""))
    if m:
        kind, scope, desc, pr = m.groups()
        line = f"- **{scope}**: {desc} (#{pr})"
        if kind == "feat": feats.append(line)
        elif kind == "fix": fixes.append(line)
prev = open(f"{repo}/tags/prev_manifest.txt").readlines()
curr = open(f"{repo}/tags/curr_manifest.txt").readlines()
changes = 0
diff_lines = []
for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, prev, curr).get_opcodes():
    if tag in ("replace", "delete"):
        for l in prev[i1:i2]:
            changes += 1
            diff_lines.append(f"- removed: {l.rstrip()}")
    if tag in ("replace", "insert"):
        for l in curr[j1:j2]:
            changes += 1
            diff_lines.append(f"- added: {l.rstrip()}")
parts = ["# Release Notes", "", "## Features", *feats, "", "## Fixes", *fixes, "", "## Manifest Diff", *diff_lines, ""]
open(out_path, "w").write("\n".join(parts))
print(f"features={len(feats)} fixes={len(fixes)} manifest_changes={changes}")
PY
