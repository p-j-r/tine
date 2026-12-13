#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

routes=()
while IFS= read -r rel; do
  [ -n "$rel" ] && routes+=("$rel")
done < <(cd "$EH_REPO_DIR" && find routes -type f -name '*.rs' | LC_ALL=C sort)

handles=()
for r in "${routes[@]}"; do
  handles+=("$("$EH_CLI" agents spawn --prompt "Audit RBAC authz in $r" --budget 400000 --grant "repo:file:$r:ro")")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
flagged=0
critical=0
out="$EH_WORK_DIR/authz_report.md"
printf '# Authz Middleware Audit

| Route | Severity | Summary |
|---|---|---|
' > "$out"

for i in "${!routes[@]}"; do
  r="${routes[$i]}"
  if [ "$(printf '%s' "$reports_json" | jq -r ".[$i].ok")" = "true" ]; then
    found="$(printf '%s' "$reports_json" | jq -r ".[$i].report.found")"
    sev="$(printf '%s' "$reports_json" | jq -r --argjson i "$i" '.[$i].report.data.severity // "none"')"
    summary="$(printf '%s' "$reports_json" | jq -r ".[$i].report.summary")"
    if [ "$found" = "true" ]; then
      flagged=$((flagged + 1))
      if [ "$sev" = "critical" ]; then
        critical=$((critical + 1))
      fi
    fi
    printf '| %s | %s | %s |
' "$r" "$sev" "$summary" >> "$out"
  fi
done

printf 'routes=%d flagged=%d critical=%d
' "${#routes[@]}" "$flagged" "$critical"
