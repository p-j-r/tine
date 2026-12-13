#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

migrations=()
while IFS= read -r rel; do
  [ -n "$rel" ] && migrations+=("$rel")
done < <(cd "$EH_REPO_DIR" && find migrations -maxdepth 1 -type f -name '*.sql' | LC_ALL=C sort)

handles=()
for m in "${migrations[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit SQL migration safety for $m" --budget 250000 --grant "repo:file:$m:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
unsafe_count=0
out="$EH_WORK_DIR/migration_audit.txt"
: > "$out"

for i in "${!migrations[@]}"; do
  m="${migrations[$i]}"
  if [ "$(printf '%s' "$reports_json" | jq -r ".[$i].ok")" = "true" ]; then
    found="$(printf '%s' "$reports_json" | jq -r ".[$i].report.found")"
    summary="$(printf '%s' "$reports_json" | jq -r ".[$i].report.summary")"
    if [ "$found" = "true" ]; then
      unsafe_count=$((unsafe_count + 1))
      printf 'UNSAFE %s: %s
' "$m" "$summary" >> "$out"
    else
      printf 'SAFE %s: %s
' "$m" "$summary" >> "$out"
    fi
  fi
done

printf 'unsafe_migrations=%d of %d
' "$unsafe_count" "${#migrations[@]}"
