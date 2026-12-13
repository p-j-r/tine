#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

prep="$(python3 - "$EH_REPO_DIR/lint/clippy_output.txt" "$EH_REPO_DIR/lint/rules.json" << 'PY'
import json, re, sys
rules = json.load(open(sys.argv[2]))
rx = re.compile(r"^(warning|error)\[(W\d+|E\d+)\]:\s+([^\s:]+)")
rows = []
corr = []
for line in open(sys.argv[1]):
    m = rx.match(line.rstrip("\n"))
    if m:
        code, f = m.group(2), m.group(3)
        b = rules.get(code, "style")
        if b == "correctness":
            corr.append(len(rows))
        rows.append([code, f, b, "queued"])
print(json.dumps({"rows": rows, "corr": corr}))
PY
)"

handles=()
while IFS= read -r idx; do
  [ -z "$idx" ] && continue
  code="$(printf '%s' "$prep" | jq -r --argjson i "$idx" '.rows[$i][0]')"
  f="$(printf '%s' "$prep" | jq -r --argjson i "$idx" '.rows[$i][1]')"
  handles+=("$("$EH_CLI" agents spawn --prompt "Triage correctness lint $code in $f" --budget 200000)")
done < <(printf '%s' "$prep" | jq -r '.corr[]')

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/lint_triage.csv" "$prep" "$reports_json" << 'PY'
import csv, json, sys
out_path = sys.argv[1]
prep = json.loads(sys.argv[2])
reports = json.loads(sys.argv[3])
rows = prep["rows"]
for idx, item in zip(prep["corr"], reports):
    if item.get("ok"):
        rows[idx][3] = item["report"].get("summary", "")
with open(out_path, "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerow(["code", "file", "bucket", "note"])
    w.writerows(rows)
print(f"warnings={len(rows)} correctness={len(prep['corr'])}")
PY
