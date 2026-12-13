#!/usr/bin/env bash
set -euo pipefail

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find manifests -type f -name '*.json' | LC_ALL=C sort)

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR" "${files[@]}" << 'PY'
import csv, json, os, posixpath, sys
repo, work = sys.argv[1], sys.argv[2]
files = sys.argv[3:]
rows = [["package", "version", "stem", "dep_count"]]
dep_counts = {}
for p in files:
    norm = posixpath.normpath(p)
    stem = os.path.splitext(os.path.basename(norm))[0]
    doc = json.load(open(f"{repo}/{norm}"))
    deps = doc.get("deps", [])
    for d in deps:
        dep_counts[d] = dep_counts.get(d, 0) + 1
    rows.append([doc["package"], doc["version"], stem, str(len(deps))])
with open(f"{work}/sbom_summary.csv", "w", newline="") as fh:
    csv.writer(fh, lineterminator="\n").writerows(rows)
with open(f"{work}/sbom_rollup.json", "w") as fh:
    fh.write(json.dumps({"dependency_usage": dep_counts, "packages": len(files)}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"packages={len(files)} unique_deps={len(dep_counts)}")
PY
