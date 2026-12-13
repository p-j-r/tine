#!/usr/bin/env bash
set -euo pipefail

csv_file="$EH_REPO_DIR/tree.csv"
scale_file="$EH_REPO_DIR/scale.txt"
out_file="$EH_WORK_DIR/tree_rollup.json"
if [ ! -f "$csv_file" ] || [ ! -f "$scale_file" ]; then
  echo "missing input file" >&2
  exit 1
fi

factor="$(tr -d ' \t\r\n' < "$scale_file")"
ids=()
pids=()
weights=()
totals=()

find_idx() {
  local target="$1"
  local k
  for k in "${!ids[@]}"; do
    if [ "${ids[$k]}" = "$target" ]; then
      printf '%d' "$k"
      return 0
    fi
  done
  return 1
}

line_no=0
while IFS=',' read -r nid pid weight || [ -n "$nid" ]; do
  line_no=$((line_no + 1))
  [ "$line_no" -eq 1 ] && continue
  weight="${weight%$'\r'}"
  [ -z "$nid" ] && continue
  ids+=("$nid")
  pids+=("$pid")
  weights+=("$weight")
  totals+=(0)
done < "$csv_file"

for i in "${!ids[@]}"; do
  w=$((weights[$i] * factor))
  weights[$i]="$w"
  cur="${ids[$i]}"
  while [ -n "$cur" ]; do
    idx="$(find_idx "$cur")" || break
    totals[$idx]=$((totals[$idx] + w))
    cur="${pids[$idx]}"
  done
done

root_idx="$(find_idx "root")"
root_total="${totals[$root_idx]}"
cache_idx="$(find_idx "cache")"
leaf_parent="${pids[$cache_idx]}"

totals_json="{}"
for i in "${!ids[@]}"; do
  totals_json="$(printf '%s' "$totals_json" | jq -c --arg k "${ids[$i]}" --argjson v "${totals[$i]}" '. + {($k): $v}')"
done

jq -S -c -n \
  --arg lp "$leaf_parent" \
  --argjson n "${#ids[@]}" \
  --argjson rt "$root_total" \
  --argjson totals "$totals_json" \
  '{leaf_parent:$lp,nodes:$n,root_total:$rt,totals:$totals}' > "$out_file"

printf 'nodes=%d root_total=%d leaf_parent=%s\n' "${#ids[@]}" "$root_total" "$leaf_parent"
