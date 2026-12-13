#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

runs=()
while IFS= read -r rel; do
  [ -n "$rel" ] && runs+=("$rel")
done < <(cd "$EH_REPO_DIR" && find test_history -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

agg_json="$(python3 - "$EH_REPO_DIR" "${runs[@]}" << 'PY'
import json, sys
repo = sys.argv[1]
stats = {}
for p in sys.argv[2:]:
    res = json.load(open(f"{repo}/{p}")).get("results", {})
    for name, ok in res.items():
        cur = stats.setdefault(name, [0, 0])
        cur[0 if ok else 1] += 1
flaky = [k for k in sorted(stats) if stats[k][0] > 0 and stats[k][1] > 0]
solid = sum(1 for k in stats if stats[k][0] == 0 and stats[k][1] > 0)
print(json.dumps({"stats": stats, "flaky": flaky, "solid_fail": solid, "total": len(stats)}))
PY
)"

handles=()
while IFS= read -r name; do
  [ -z "$name" ] && continue
  p="$(printf '%s' "$agg_json" | jq -r --arg n "$name" '.stats[$n][0]')"
  f="$(printf '%s' "$agg_json" | jq -r --arg n "$name" '.stats[$n][1]')"
  handles+=("$("$EH_CLI" agents spawn --prompt "Diagnose flaky test $name (pass=$p, fail=$f)" --budget 200000)")
done < <(printf '%s' "$agg_json" | jq -r '.flaky[]')

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/flaky_tests.txt" "$agg_json" "$reports_json" << 'PY'
import json, sys
out_path = sys.argv[1]
agg = json.loads(sys.argv[2])
reports = json.loads(sys.argv[3])
lines = []
for name, item in zip(agg["flaky"], reports):
    if item.get("ok"):
        p, f = agg["stats"][name]
        lines.append(f"FLAKY {name} (pass={p} fail={f}): {item['report'].get('summary', '')}")
with open(out_path, "w") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"tests={agg['total']} flaky={len(agg['flaky'])} solid_fail={agg['solid_fail']}")
PY
