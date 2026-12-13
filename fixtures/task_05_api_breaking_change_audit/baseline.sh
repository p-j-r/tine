#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

specs=()
while IFS= read -r rel; do
  [ -n "$rel" ] && specs+=("$rel")
done < <(cd "$EH_REPO_DIR" && find specs -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

services=()
versions=()
handles=()
for p in "${specs[@]}"; do
  service="$(jq -r '.service // "unknown"' "$EH_REPO_DIR/$p")"
  version="$(jq -r '.version // "0.0.0"' "$EH_REPO_DIR/$p")"
  services+=("$service")
  versions+=("$version")
  handles+=("$("$EH_CLI" agents spawn --prompt "Check API compatibility for $service $version ($p)" --budget 400000 --grant "repo:file:$p:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
compatible=0
breaking=0
out="$EH_WORK_DIR/breaking_changes.txt"
: > "$out"

for i in "${!specs[@]}"; do
  service="${services[$i]}"
  version="${versions[$i]}"
  if [ "$(printf '%s' "$reports_json" | jq -r ".[$i].ok")" = "true" ]; then
    found="$(printf '%s' "$reports_json" | jq -r ".[$i].report.found")"
    summary="$(printf '%s' "$reports_json" | jq -r ".[$i].report.summary")"
    if [ "$found" = "true" ]; then
      breaking=$((breaking + 1))
      printf 'BREAKING %s %s: %s
' "$service" "$version" "$summary" >> "$out"
    else
      compatible=$((compatible + 1))
      printf 'COMPATIBLE %s %s: %s
' "$service" "$version" "$summary" >> "$out"
    fi
  fi
done

printf 'compatible=%d breaking=%d
' "$compatible" "$breaking"
