#!/usr/bin/env bash
set -euo pipefail
EH_CLI="${EH_CLI:-eh}"

mkdir -p "$EH_WORK_DIR/patched"
python3 - "$EH_REPO_DIR/proposed/base.rs" "$EH_REPO_DIR/proposed/fix.patch" "$EH_WORK_DIR/patched/lib.rs" << 'PY'
import re, sys
base_text = open(sys.argv[1]).read()
patch_text = open(sys.argv[2]).read()
lines = base_text.splitlines()
trailing = base_text.endswith("\n")
plines = patch_text.splitlines()
i = 0; offset = 0
while i < len(plines):
    line = plines[i]
    if not line.startswith("@@"): i += 1; continue
    start = int(re.match(r"^@@ -(\d+)", line).group(1))
    cursor = max(0, start - 1 + offset)
    i += 1
    while i < len(plines) and not plines[i].startswith("@@"):
        hl = plines[i]
        if hl.startswith(" "): cursor += 1
        elif hl.startswith("-"): del lines[cursor]; offset -= 1
        elif hl.startswith("+"): lines.insert(cursor, hl[1:]); cursor += 1; offset += 1
        i += 1
out = "\n".join(lines) + ("\n" if (trailing or lines) else "")
open(sys.argv[3], "w").write(out)
PY

lint_json="$("$EH_CLI" exec run --cmd "tine-lint check" --timeout 15)"
tests_json="$("$EH_CLI" exec run --cmd "cargo test --smoke" --timeout 30)"
lint_code="$(printf '%s' "$lint_json" | jq -r '.exit_code')"
tests_code="$(printf '%s' "$tests_json" | jq -r '.exit_code')"
lint_ok="false"; [ "$lint_code" -eq 0 ] && lint_ok="true"
tests_ok="false"; [ "$tests_code" -eq 0 ] && tests_ok="true"
plen="$(wc -c < "$EH_WORK_DIR/patched/lib.rs" | tr -d ' ')"

verdicts_json="$("$EH_CLI" judge ask --state "lint_ok=$lint_ok tests_ok=$tests_ok patched_len=$plen" --question "Is the patch verified for landing?")"

python3 - "$EH_WORK_DIR/pipeline_verdict.json" "$lint_ok" "$tests_ok" "$verdicts_json" << 'PY'
import json, sys
out_path, lint_ok, tests_ok, vjson = sys.argv[1], sys.argv[2] == "true", sys.argv[3] == "true", json.loads(sys.argv[4])
verdicts = vjson.get("verdicts", [])
verdict = bool(verdicts) and all(v.get("answer") for v in verdicts)
open(out_path, "w").write(json.dumps({"lint_ok": lint_ok, "tests_ok": tests_ok, "verdict": verdict}, sort_keys=True, separators=(",", ":")) + "\n")
print(f"lint_ok={'true' if lint_ok else 'false'} tests_ok={'true' if tests_ok else 'false'} verdict={'true' if verdict else 'false'}")
PY
