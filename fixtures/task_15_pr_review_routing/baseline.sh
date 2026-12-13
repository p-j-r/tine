#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find prs -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

handles=()
pending=()
for i in "${!files[@]}"; do
  p="${files[$i]}"
  has_sql="$(jq '[.files[] | select(endswith(".sql"))] | length' "$EH_REPO_DIR/$p")"
  if [ "$has_sql" -eq 0 ]; then
    pr="$(jq -r '.pr' "$EH_REPO_DIR/$p")"
    handles+=("$("$EH_CLI" agents spawn --prompt "Route reviewer for $pr" --budget 200000 --grant "repo:file:$p:ro")")
    pending+=("$i")
  fi
done

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/pr_routing.json" "$reports_json" "${#files[@]}" "${files[@]}" "${#pending[@]}" "${pending[@]}" << 'PY'
import json, sys
repo = sys.argv[1]
out_path = sys.argv[2]
reports = json.loads(sys.argv[3])
nf = int(sys.argv[4])
files = sys.argv[5:5+nf]
np = int(sys.argv[5+nf])
pending = [int(x) for x in sys.argv[6+nf:6+nf+np]]

routes = []
for f in files:
    doc = json.load(open(f"{repo}/{f}"))
    has_sql = any(str(x).endswith(".sql") for x in doc.get("files", []))
    routes.append([doc["pr"], "database" if has_sql else ""])

for idx, item in zip(pending, reports):
    if item.get("ok"):
        routes[idx][1] = (item["report"].get("data") or {}).get("reviewer", "core")

db_count = sum(1 for _, r in routes if r == "database")
items = [{"pr": pr, "reviewer": rev} for pr, rev in routes]
with open(out_path, "w") as fh:
    fh.write(json.dumps({"routing": items}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"prs={len(routes)} database={db_count}")
PY
