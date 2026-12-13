#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find crashes -maxdepth 1 -type f -name '*.txt' | LC_ALL=C sort)

counts_json="$(python3 - "$EH_REPO_DIR" "${files[@]}" << 'PY'
import json, re, sys
repo = sys.argv[1]
files = sys.argv[2:]
re_exc = re.compile(r"^Exception:\s+(\S+)")
re_frame = re.compile(r"^\s+at\s+([A-Za-z0-9_]+)")
counts = {}
for p in files:
    exc, frame = "Unknown", "unknown"
    with open(f"{repo}/{p}") as fh:
        for line in fh:
            m1 = re_exc.match(line.rstrip("\n"))
            if m1:
                exc = m1.group(1)
            elif frame == "unknown":
                m2 = re_frame.match(line.rstrip("\n"))
                if m2:
                    frame = m2.group(1)
    sig = f"{exc}@{frame}"
    counts[sig] = counts.get(sig, 0) + 1
print(json.dumps(counts, sort_keys=True))
PY
)"

sigs=()
while IFS= read -r s; do
  [ -n "$s" ] && sigs+=("$s")
done < <(printf '%s' "$counts_json" | jq -r 'keys[]')

handles=()
for sig in "${sigs[@]}"; do
  cnt="$(printf '%s' "$counts_json" | jq -r --arg s "$sig" '.[$s]')"
  handles+=("$("$EH_CLI" agents spawn --prompt "Triage crash signature $sig (count=$cnt)" --budget 250000)")
done

reports_json="$("$EH_CLI" agents join_all "${handles[@]}")"
python3 - "$EH_WORK_DIR/crash_buckets.json" "$counts_json" "$reports_json" "${#files[@]}" "${sigs[@]}" << 'PY'
import json, sys
out_path = sys.argv[1]
counts = json.loads(sys.argv[2])
reports = json.loads(sys.argv[3])
n_files = int(sys.argv[4])
sigs = sys.argv[5:]
buckets = []
for sig, item in zip(sigs, reports):
    if item.get("ok"):
        rep = item["report"]
        buckets.append({
            "count": counts[sig],
            "owner": (rep.get("data") or {}).get("owner"),
            "signature": sig,
            "summary": rep.get("summary", ""),
        })
with open(out_path, "w") as fh:
    fh.write(json.dumps({"buckets": buckets}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"crashes={n_files} unique_buckets={len(sigs)}")
PY
