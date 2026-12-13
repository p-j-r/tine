async function run(cx) {
  const workers = await cx.repo.glob("workers/*.rs");
  const handles = [];
  for (const w of workers) {
    const grant = (await cx.repo.file(w)).read_only();
    const task = Task.new(`Audit ${w} for PII or token logging`)
      .budget_microusd(300_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let leaks = 0;
  const byKind = new Map();
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok && res.value.found()) {
      const rep = res.value;
      leaks += 1;
      const kind = rep.data()?.kind ?? "unknown";
      byKind.set(kind, (byKind.get(kind) ?? 0) + 1);
      lines.push(`LEAK ${workers[i]} [${kind}]: ${rep.summary()}`);
    }
  }
  for (const k of Array.from(byKind.keys()).sort()) {
    lines.push(`COUNT ${k}=${byKind.get(k)}`);
  }
  await cx.work.write("pii_findings.txt", `${lines.join("\n")}\n`);
  console.log(`workers=${workers.length} leaks=${leaks}`);
}
