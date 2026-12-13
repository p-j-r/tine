#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

templates=()
while IFS= read -r rel; do
  [ -n "$rel" ] && templates+=("$rel")
done < <(cd "$EH_REPO_DIR" && find templates -maxdepth 1 -type f -name '*.html' | LC_ALL=C sort)

handles=()
for t in "${templates[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit HTML template $t for XSS" --budget 250000 --profile security --grant "repo:file:$t:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
risks=0
out="$EH_WORK_DIR/xss_report.txt"
: > "$out"

for i in "${!templates[@]}"; do
  t="${templates[$i]}"
  if [ "$(printf '%s' "$reports_json" | jq -r ".[$i].ok")" = "true" ]; then
    found="$(printf '%s' "$reports_json" | jq -r ".[$i].report.found")"
    summary="$(printf '%s' "$reports_json" | jq -r ".[$i].report.summary")"
    if [ "$found" = "true" ]; then
      risks=$((risks + 1))
      printf 'RISK %s: %s
' "$t" "$summary" >> "$out"
    else
      printf 'SAFE %s: %s
' "$t" "$summary" >> "$out"
    fi
  fi
done

printf 'templates=%d xss_risks=%d
' "${#templates[@]}" "$risks"
