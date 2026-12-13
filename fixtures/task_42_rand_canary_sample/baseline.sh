#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

shards=()
while IFS= read -r n; do
  [ -n "$n" ] && shards+=("$n")
done < <(cd "$EH_REPO_DIR/shards" && find . -maxdepth 1 -type f | sed 's|^\./||' | LC_ALL=C sort)

len="${#shards[@]}"
i=$((len - 1))
while [ "$i" -ge 1 ]; do
  j="$("$EH_CLI" rand range --low 0 --high "$((i + 1))")"
  tmp="${shards[$i]}"
  shards[$i]="${shards[$j]}"
  shards[$j]="$tmp"
  i=$((i - 1))
done

port="$("$EH_CLI" rand range --low 8000 --high 9000)"
ts="$("$EH_CLI" clock now)"

s0="${shards[0]}"
s1="${shards[1]}"
h0="$("$EH_CLI" agents spawn --prompt "Probe canary $s0 on port $port" --budget 200000 --grant "repo:file:shards/$s0:ro")"
h1="$("$EH_CLI" agents spawn --prompt "Probe canary $s1 on port $port" --budget 200000 --grant "repo:file:shards/$s1:ro")"
reports_json="$("$EH_CLI" agents join_all "$h0" "$h1")"

python3 - "$EH_WORK_DIR/canary_plan.json" "$port" "$ts" "$s0" "$s1" "$reports_json" << 'PY'
import json, sys
out_path, port, ts, s0, s1 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
reports = json.loads(sys.argv[6])
selected = [s0, s1]
probes = []
for s, item in zip(selected, reports):
    if item.get("ok"):
        probes.append({"shard": s, "summary": item["report"].get("summary", "")})
root = {"port": port, "probes": probes, "selected": selected, "timestamp_ms": ts}
open(out_path, "w").write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"port={port} selected={s0},{s1}")
PY
