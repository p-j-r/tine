#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

initial="$("$EH_CLI" transcript read)"
votes_files=()
while IFS= read -r rel; do
  [ -n "$rel" ] && votes_files+=("$rel")
done < <(cd "$EH_REPO_DIR" && find votes -maxdepth 1 -type f -name '*.json' | LC_ALL=C sort)

ts="$("$EH_CLI" clock now)"
next_info="$(python3 - "$EH_REPO_DIR" "$initial" "$ts" "${votes_files[@]}" << 'PY'
import json, sys
repo, initial, ts = sys.argv[1], json.loads(sys.argv[2]), int(sys.argv[3])
rnd = int(initial.get("round", 0)) + 1
tally = {}
for vf in sys.argv[4:]:
    c = json.load(open(f"{repo}/{vf}")).get("candidate", "none")
    tally[c] = tally.get(c, 0) + 1
winner, best = "none", -1
for c in sorted(tally):
    if tally[c] > best:
        best, winner = tally[c], c
next_json = json.dumps({"leader": winner, "round": rnd, "updated_at": ts}, sort_keys=True, separators=(",", ":"))
print(json.dumps({"leader": winner, "round": rnd, "next_json": next_json}))
PY
)"

winner="$(printf '%s' "$next_info" | jq -r '.leader')"
rnd="$(printf '%s' "$next_info" | jq -r '.round')"
next_json="$(printf '%s' "$next_info" | jq -r '.next_json')"
accepted="$("$EH_CLI" transcript propose --json "$next_json")"
persisted="$("$EH_CLI" transcript read)"
verdicts_json="$("$EH_CLI" judge ask --state "$persisted" --question "Was consensus quorum reached?")"

python3 - "$EH_WORK_DIR/consensus_state.json" "$accepted" "$winner" "$rnd" "$persisted" "$verdicts_json" << 'PY'
import json, sys
out_path, acc_s, winner, rnd, persisted, vjson = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), sys.argv[5], json.loads(sys.argv[6])
acc = (acc_s.strip() == "true")
verdicts = vjson.get("verdicts", [])
quorum = bool(verdicts) and all(v.get("answer") for v in verdicts)
out_obj = {
    "accepted": acc,
    "leader": winner,
    "quorum": quorum,
    "round": rnd,
    "transcript": json.loads(persisted),
}
open(out_path, "w").write(json.dumps(out_obj, sort_keys=True, separators=(",", ":")) + "\n")
print(f"accepted={'true' if acc else 'false'} round={rnd} leader={winner}")
PY
