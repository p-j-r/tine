#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

manifest="$(cat "$EH_REPO_DIR/release/manifest.json")"
changelog="$(cat "$EH_REPO_DIR/release/changelog.md")"
state="manifest=${manifest}
changelog=${changelog}"
verdicts_json="$("$EH_CLI" judge ask --state "$state" --question "Are all tests passing?" --question "Is the changelog complete?")"
ts="$("$EH_CLI" clock now)"

python3 - "$EH_WORK_DIR/release_gate.json" "$verdicts_json" "$ts" << 'PY'
import json, sys
out_path = sys.argv[1]
verdicts = json.loads(sys.argv[2]).get("verdicts", [])
ts = int(sys.argv[3])
approved = bool(verdicts) and all(v.get("answer") for v in verdicts)
root = {"approved": approved, "timestamp_ms": ts, "verdicts": verdicts}
open(out_path, "w").write(json.dumps(root, sort_keys=True, separators=(",", ":")) + "\n")
print(f"approved={'true' if approved else 'false'} ts={ts}")
PY
