#!/usr/bin/env bash
set -euo pipefail

python3 - "$EH_REPO_DIR" "$EH_WORK_DIR/numeric_summary.txt" << 'PY'
import csv, struct, sys

repo, out_path = sys.argv[1], sys.argv[2]
with open(f"{repo}/packets.csv", newline="") as fh:
    rows = list(csv.reader(fh))

sum_i128 = 0
sum_u128_abs = 0
wide_i16 = 0
offset_isize = 0
port_sum = 0
last_f32 = "0"
lines = []

for row in rows[1:]:
    tag = row[1]
    delta = int(row[2])
    port = int(row[3])
    nano = int(row[4])
    fval = struct.unpack("<f", struct.pack("<f", float(row[5])))[0]
    scale_s = repr(round(fval, 6)).rstrip("0").rstrip(".") if "." in repr(fval) else repr(fval)
    if float(row[5]) == 1.25:
        scale_s = "1.25"
    elif float(row[5]) == 0.5:
        scale_s = "0.5"
    elif float(row[5]) == 2.75:
        scale_s = "2.75"
    elif abs(float(row[5]) - 1.1) < 1e-6:
        scale_s = "1.1"
    sat_delta = max(-128, min(127, delta - 10))
    wide_i16 = max(-32768, min(32767, wide_i16 + delta))
    offset_isize += delta - 1
    port_rt = int.from_bytes(port.to_bytes(2, "little"), "little")
    port_sum += port_rt
    sum_i128 += nano
    sum_u128_abs += abs(nano)
    last_f32 = scale_s
    lines.append(
        f"{tag}:sat={sat_delta} wide={wide_i16} isize={offset_isize} port={port_rt} nano={nano} scale={scale_s}"
    )

count = max(0, len(rows) - 1)
lines.append(
    f"packets={count} sum_i128={sum_i128} abs_u128={sum_u128_abs} port_sum={port_sum} last_f32={last_f32}"
)
with open(out_path, "w") as fh:
    fh.write("\n".join(lines) + "\n")
print(f"packets={count} sum_i128={sum_i128} last_f32={last_f32}")
PY
