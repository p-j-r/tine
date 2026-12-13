#!/usr/bin/env bash
set -euo pipefail

EH_CLI="${EH_CLI:-eh}"

modules=()
while IFS= read -r rel; do
  modules+=("$rel")
done < <(cd "$EH_REPO_DIR" && find src -type f -name '*.rs' | LC_ALL=C sort)

handles=()
for m in "${modules[@]}"; do
  id="$("$EH_CLI" agents spawn --prompt "Audit $m for unsafe SQL" --budget 500000 --grant "repo:file:$m:ro")"
  handles+=("$id")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"

flagged=0
out_file="$EH_WORK_DIR/audit_summary.txt"
: > "$out_file"

for i in "${!modules[@]}"; do
  m="${modules[$i]}"
  item_ok="$(printf '%s' "$reports_json" | jq -r ".[$i].ok")"
  if [ "$item_ok" = "true" ]; then
    found="$(printf '%s' "$reports_json" | jq -r ".[$i].report.found")"
    summary="$(printf '%s' "$reports_json" | jq -r ".[$i].report.summary")"
    if [ "$found" = "true" ]; then
      flagged=$((flagged + 1))
      printf 'FLAGGED %s: %s\n' "$m" "$summary" >> "$out_file"
    else
      printf 'CLEAN %s: %s\n' "$m" "$summary" >> "$out_file"
    fi
  else
    err="$(printf '%s' "$reports_json" | jq -r ".[$i].error // \"agent failed\"")"
    printf 'ERROR %s: %s\n' "$m" "$err" >> "$out_file"
  fi
done

total="${#modules[@]}"
printf '%d of %d modules flagged\n' "$flagged" "$total" >> "$out_file"
printf '%d of %d modules flagged\n' "$flagged" "$total"
