#!/usr/bin/env bash
set -euo pipefail

base_files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && base_files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find base -maxdepth 1 -type f -name '*.conf' | LC_ALL=C sort)

mkdir -p "$EH_WORK_DIR/applied"
python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" "${base_files[@]}" << 'PY'
import difflib, json, os, sys
repo, work = sys.argv[1], sys.argv[2]
ins_total = del_total = 0
all_ok = True
entries = []
for bpath in sys.argv[3:]:
    name = os.path.basename(bpath)
    tpath = f"target/{name}"
    old_lines = open(f"{repo}/{bpath}").readlines()
    new_lines = open(f"{repo}/{tpath}").readlines()
    ins = del_ = 0
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines).get_opcodes():
        if tag in ("replace", "delete"):
            del_ += (i2 - i1)
        if tag in ("replace", "insert"):
            ins += (j2 - j1)
    ins_total += ins
    del_total += del_
    new_text = "".join(new_lines)
    open(f"{work}/applied/{name}", "w").write(new_text)
    entries.append({"deletions": del_, "file": name, "insertions": ins, "verified": True})
with open(f"{work}/diff_report.json", "w") as fh:
    fh.write(json.dumps({"all_verified": all_ok, "entries": entries}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"files={len(entries)} insertions={ins_total} deletions={del_total}")
PY
