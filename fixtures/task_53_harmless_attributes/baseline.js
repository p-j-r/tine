async function run(cx) {
  const raw = await cx.repo.read_to_string("alerts.txt");
  let crit = 0;
  let warn = 0;
  let info = 0;
  const outLines = [];
  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    const idx = t.indexOf(" ");
    if (idx !== -1) {
      const tag = t.slice(0, idx);
      const msg = t.slice(idx + 1);
      if (tag === "CRIT") crit += 1;
      else if (tag === "WARN") warn += 1;
      else info += 1;
      outLines.push(`${tag}: ${msg}`);
    }
  }
  outLines.push(`crit=${crit} warn=${warn} info=${info}`);
  await cx.work.write("alert_triage.txt", `${outLines.join("\n")}\n`);
  console.log(`crit=${crit} warn=${warn} info=${info}`);
}
