#!/usr/bin/env bash
set -euo pipefail

in_file="$EH_REPO_DIR/alerts.txt"
out_file="$EH_WORK_DIR/alert_triage.txt"
if [ ! -f "$in_file" ]; then
  echo "missing $in_file" >&2
  exit 1
fi

crit=0
warn=0
info=0
: > "$out_file"

while IFS= read -r raw || [ -n "$raw" ]; do
  trimmed="${raw#"${raw%%[![:space:]]*}"}"
  trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"
  [ -z "$trimmed" ] && continue
  case "$trimmed" in
    *" "*)
      tag="${trimmed%% *}"
      msg="${trimmed#* }"
      ;;
    *)
      continue
      ;;
  esac
  if [ "$tag" = "CRIT" ]; then
    crit=$((crit + 1))
    lbl="CRIT"
  elif [ "$tag" = "WARN" ]; then
    warn=$((warn + 1))
    lbl="WARN"
  else
    info=$((info + 1))
    lbl="INFO"
  fi
  printf '%s: %s\n' "$lbl" "$msg" >> "$out_file"
done < "$in_file"

printf 'crit=%d warn=%d info=%d\n' "$crit" "$warn" "$info" >> "$out_file"
printf 'crit=%d warn=%d info=%d\n' "$crit" "$warn" "$info"
