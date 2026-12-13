#!/usr/bin/env bash
set -euo pipefail

paths=()
while IFS= read -r rel; do
  [ -n "$rel" ] && paths+=("$rel")
done < <(cd "$EH_REPO_DIR" && find items -maxdepth 1 -type f -name '*.txt' | LC_ALL=C sort)

items_json="[]"
total_bytes=0
first=""
last=""

for p in "${paths[@]}"; do
  full="$EH_REPO_DIR/$p"
  if [ ! -f "$full" ]; then
    echo "missing $full" >&2
    exit 1
  fi
  sz=$(wc -c < "$full" | tr -d ' ')
  total_bytes=$((total_bytes + sz))
  content=$(tr -d '\r\n' < "$full")
  [ -z "$first" ] && first="$content"
  last="$content"
  items_json="$(printf '%s' "$items_json" | jq -c --arg v "$content" '. + [$v]')"
done

count="${#paths[@]}"
jq -c -n \
  --arg first "$first" \
  --arg last "$last" \
  --argjson items "$items_json" \
  --argjson reads "$count" \
  --argjson total_bytes "$total_bytes" \
  '{first:$first,items:$items,last:$last,reads:$reads,total_bytes:$total_bytes}' > "$EH_WORK_DIR/join_summary.json"

printf 'reads=%d total_bytes=%d first=%s last=%s\n' "$count" "$total_bytes" "$first" "$last"
