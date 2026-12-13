#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

plan_json="$(python3 - "$EH_REPO_DIR/alerts/dependabot.json" "$EH_REPO_DIR/repo_sbom.json" << 'PY'
import json, sys
alerts = json.load(open(sys.argv[1])).get("alerts", [])
pkgs = json.load(open(sys.argv[2])).get("packages", {})
act = []
ignored = 0
for a in alerts:
    if pkgs.get(a["package"], "dev") == "runtime" and a["severity"] in ("critical", "high"):
        act.append([a["cve"], a["package"], a["severity"]])
    else:
        ignored += 1
print(json.dumps({"act": act, "ignored": ignored}))
PY
)"

handles=()
while IFS=$'\t' read -r cve pkg sev; do
  [ -z "$cve" ] && continue
  handles+=("$("$EH_CLI" agents spawn --prompt "Plan upgrade for $cve affecting runtime package $pkg ($sev)" --budget 250000)")
done < <(printf '%s' "$plan_json" | jq -r '.act[] | @tsv')

if [ "${#handles[@]}" -gt 0 ]; then
  reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
else
  reports_json="[]"
fi

python3 - "$EH_WORK_DIR/cve_triage.json" "$plan_json" "$reports_json" << 'PY'
import json, sys
out_path = sys.argv[1]
plan = json.loads(sys.argv[2])
reports = json.loads(sys.argv[3])
actions = []
for (cve, pkg, sev), item in zip(plan["act"], reports):
    if item.get("ok"):
        rep = item["report"]
        actions.append({
            "cve": cve,
            "fix_version": (rep.get("data") or {}).get("fix_version"),
            "package": pkg,
            "severity": sev,
            "summary": rep.get("summary", ""),
        })
root = {"actions": actions, "ignored": plan["ignored"]}
with open(out_path, "w") as fh:
    fh.write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"actionable={len(plan['act'])} ignored={plan['ignored']}")
PY
