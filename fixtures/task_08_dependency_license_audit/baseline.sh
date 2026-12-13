#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

paths=()
while IFS= read -r rel; do
  [ -n "$rel" ] && paths+=("$rel")
done < <(cd "$EH_REPO_DIR" && find packages -mindepth 2 -maxdepth 2 -type f -name 'manifest.json' | LC_ALL=C sort)

names=()
licenses=()
handles=()
for p in "${paths[@]}"; do
  name="$(jq -r '.name // "unknown"' "$EH_REPO_DIR/$p")"
  license="$(jq -r '.license // "UNKNOWN"' "$EH_REPO_DIR/$p")"
  names+=("$name")
  licenses+=("$license")
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit license $license for package $name" --budget 200000 --grant "repo:file:$p:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/license_audit.csv" "$reports_json" "${#paths[@]}" "${names[@]}" "${licenses[@]}" << 'PY'
import csv, json, sys
out_path = sys.argv[1]
reports = json.loads(sys.argv[2])
n = int(sys.argv[3])
names = sys.argv[4:4+n]
licenses = sys.argv[4+n:4+2*n]
noncompliant = 0
rows = [["package", "license", "compliant", "summary"]]
for name, lic, item in zip(names, licenses, reports):
    if item.get("ok"):
        rep = item["report"]
        comp = not bool(rep.get("found"))
        if not comp:
            noncompliant += 1
        rows.append([name, lic, "true" if comp else "false", rep.get("summary", "")])
with open(out_path, "w", newline="") as fh:
    w = csv.writer(fh, lineterminator="\n")
    w.writerows(rows)
print(f"noncompliant={noncompliant} of {n}")
PY
