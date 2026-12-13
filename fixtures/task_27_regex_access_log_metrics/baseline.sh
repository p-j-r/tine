#!/usr/bin/env bash
set -euo pipefail

logs=()
while IFS= read -r rel; do
  [ -n "$rel" ] && logs+=("$rel")
done < <(cd "$EH_REPO_DIR" && find access -maxdepth 1 -type f -name '*.log' | LC_ALL=C sort)

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/traffic_report.json" "${logs[@]}" << 'PY'
import json, posixpath, re, sys
repo, out_path = sys.argv[1], sys.argv[2]
rx = re.compile(r"^(GET|POST|PUT)\s+(\S+)\s+(\d{3})\s+(\d+)ms$")
by_path = {}
reqs = err5 = max_ms = 0
for f in sys.argv[3:]:
    for line in open(f"{repo}/{f}"):
        m = rx.match(line.rstrip("\n"))
        if m:
            norm = posixpath.normpath(m.group(2).lstrip("/"))
            status = int(m.group(3))
            ms = int(m.group(4))
            reqs += 1
            if status >= 500:
                err5 += 1
            if ms > max_ms:
                max_ms = ms
            by_path[norm] = by_path.get(norm, 0) + 1
root = {"by_path": by_path, "errors_5xx": err5, "max_ms": max_ms, "requests": reqs}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"requests={reqs} errors_5xx={err5} max_ms={max_ms}")
PY
