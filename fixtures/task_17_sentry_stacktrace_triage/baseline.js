async function run(cx) {
  const files = await cx.repo.glob("crashes/*.txt");
  const reExc = TineRegex.new("^Exception:\\s+(\\S+)");
  const reFrame = TineRegex.new("^\\s+at\\s+([A-Za-z0-9_]+)");
  const counts = new Map();

  for (const p of files) {
    const content = await cx.repo.read_to_string(p);
    let exc = "Unknown";
    let frame = "unknown";
    for (const line of content.split(/\r?\n/)) {
      const c1 = reExc.captures(line);
      if (c1 && c1.as_str(1)) {
        exc = c1.as_str(1);
      } else if (frame === "unknown") {
        const c2 = reFrame.captures(line);
        if (c2 && c2.as_str(1)) frame = c2.as_str(1);
      }
    }
    const sig = `${exc}@${frame}`;
    counts.set(sig, (counts.get(sig) ?? 0) + 1);
  }

  const sigs = Array.from(counts.keys()).sort();
  const handles = [];
  for (const sig of sigs) {
    const task = Task.new(`Triage crash signature ${sig} (count=${counts.get(sig)})`)
      .budget_microusd(250_000);
    handles.push(await cx.agents.spawn(task));
  }

  const reports = await join_all(handles);
  const buckets = [];
  for (let i = 0; i < reports.length; i++) {
    if (reports[i].ok) {
      const rep = reports[i].value;
      const sig = sigs[i];
      buckets.push({
        count: counts.get(sig),
        owner: rep.data()?.owner ?? null,
        signature: sig,
        summary: rep.summary(),
      });
    }
  }
  await cx.work.write("crash_buckets.json", `${TineJson.to_string({ buckets })}\n`);
  console.log(`crashes=${files.length} unique_buckets=${sigs.length}`);
}
