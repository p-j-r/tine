function clampI8(n) {
  if (n < -128) return -128;
  if (n > 127) return 127;
  return n;
}

function clampI16(n) {
  if (n < -32768) return -32768;
  if (n > 32767) return 32767;
  return n;
}

async function run(cx) {
  const raw = await cx.repo.read_to_string("packets.csv");
  const rows = TineCsv.parse(raw);
  let sumI128 = 0n;
  let sumU128Abs = 0n;
  let wideI16 = 0;
  let offsetIsize = 0;
  let portSum = 0;
  let lastF32Str = "0";
  const reportLines = [];

  for (let i = 1; i < rows.length; i++) {
    const row = rows[i];
    const tag = row[1];
    const delta = Number(row[2]);
    const port = Number(row[3]) & 0xffff;
    const nano = BigInt(row[4]);
    const scaleStr = String(Number(row[5]));
    const satDelta = clampI8(delta - 10);
    wideI16 = clampI16(wideI16 + delta);
    offsetIsize += delta - 1;
    const portRt = ((port & 0xff) | ((port >> 8) << 8)) & 0xffff;
    portSum += portRt;
    sumI128 += nano;
    sumU128Abs += nano < 0n ? -nano : nano;
    lastF32Str = scaleStr;
    reportLines.push(
      `${tag}:sat=${satDelta} wide=${wideI16} isize=${offsetIsize} port=${portRt} nano=${nano} scale=${scaleStr}`
    );
  }
  const count = Math.max(0, rows.length - 1);
  reportLines.push(
    `packets=${count} sum_i128=${sumI128} abs_u128=${sumU128Abs} port_sum=${portSum} last_f32=${lastF32Str}`
  );
  await cx.work.write("numeric_summary.txt", `${reportLines.join("\n")}\n`);
  console.log(`packets=${count} sum_i128=${sumI128} last_f32=${lastF32Str}`);
}
