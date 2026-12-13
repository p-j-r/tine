#!/usr/bin/env bash
set -euo pipefail

in_file="$EH_REPO_DIR/vectors.txt"
out_file="$EH_WORK_DIR/vec_report.txt"
if [ ! -f "$in_file" ]; then
  echo "missing $in_file" >&2
  exit 1
fi

xs=()
ys=()
while IFS= read -r line || [ -n "$line" ]; do
  set -- $line
  if [ "$#" -eq 3 ]; then
    xs+=("$2")
    ys+=("$3")
  fi
done < "$in_file"

sx=0
sy=0
: > "$out_file"
for i in "${!xs[@]}"; do
  x="${xs[$i]}"
  y="${ys[$i]}"
  sx=$((sx + x))
  sy=$((sy + y))
  s="($x,$y)"
  printf 'item=%8s coords=(%d,%d)\n' "$s" "$x" "$y" >> "$out_file"
done

dx=$((sx - 2))
dy=$((sy - 3))
nx=$((-sx))
ny=$((-sy))
printf 'sum=Vec2 { x: %d, y: %d } neg=(%d,%d) delta=(%d,%d)\n' "$sx" "$sy" "$nx" "$ny" "$dx" "$dy" >> "$out_file"

count="${#xs[@]}"
last_idx=$((count - 1))
rx="${xs[$last_idx]}"
ry="${ys[$last_idx]}"
printf 'count=%d rev_first=(%d,%d)\n' "$count" "$rx" "$ry" >> "$out_file"
printf 'count=%d sum=(%d,%d) rev_first=(%d,%d)\n' "$count" "$sx" "$sy" "$rx" "$ry"
