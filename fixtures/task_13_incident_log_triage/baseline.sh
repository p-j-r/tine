#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

logs=()
while IFS= read -r rel; do
  [ -n "$rel" ] && logs+=("$rel")
done < <(cd "$EH_REPO_DIR" && find logs -maxdepth 1 -type f -name '*.log' | LC_ALL=C sort)

counts_json="$(python3 - "$EH_REPO_DIR" "${logs[@]}" << 'PY'
import json, re, sys
repo = sys.argv[1]
logs = sys.argv[2:]
rx = re.compile(r"^(PANIC|ERROR|WARN|INFO)\s+")
counts = {}
escalate = []
for p in logs:
    needs = False
    with open(f"{repo}/{p}") as fh:
        for line in fh:
            m = rx.match(line.rstrip("\n"))
            if m:
                sev = m.group(1)
                counts[sev] = counts.get(sev, 0) + 1
                if sev in ("PANIC", "ERROR"):
                    needs = True
    if needs:
        escalate.append(p)
print(json.dumps({"counts": counts, "escalate": escalate}))
PY
)"

escalate_paths=()
while IFS= read -r rel; do
  [ -n "$rel" ] && escalate_paths+=("$rel")
done < <(printf '%s' "$counts_json" | jq -r '.escalate[]')

handles=()
if [ "${#escalate_paths[@]}" -gt 0 ]; then
  for p in "${escalate_paths[@]}"; do
    handles+=("$("$EH_CLI" agents spawn --prompt "Triage incident log $p" --budget 300000 --grant "repo:file:$p:ro")")
  done
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/triage_summary.json" "$counts_json" "$reports_json" << 'PY'
import json, sys
out_path = sys.argv[1]
info = json.loads(sys.argv[2])
reports = json.loads(sys.argv[3])
escalations = []
for p, item in zip(info["escalate"], reports):
    if item.get("ok"):
        rep = item["report"]
        escalations.append({
            "log": p,
            "summary": rep.get("summary", ""),
            "team": (rep.get("data") or {}).get("team"),
        })
root = {"counts": info["counts"], "escalations": escalations}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
p_n = info["counts"].get("PANIC", 0)
e_n = info["counts"].get("ERROR", 0)
print(f"panic={p_n} error={e_n} escalated={len(info['escalate'])}")
PY
