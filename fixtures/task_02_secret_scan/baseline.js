async function run(cx) {
  const seen = new Set();
  const files = [];
  for (const p of await cx.repo.glob("config/**/*")) {
    if (!seen.has(p)) { seen.add(p); files.push(p); }
  }
  for (const p of await cx.repo.glob("src/**/*")) {
    if (!seen.has(p)) { seen.add(p); files.push(p); }
  }
  files.sort();

  const handles = [];
  for (const f of files) {
    const cap = (await cx.repo.file(f)).read_only();
    const task = Task.new(`Scan ${f} for hardcoded secrets`)
      .budget_microusd(300_000)
      .grant(cap);
    handles.push(await cx.agents.spawn(task));
  }

  const reports = await join_all(handles);
  const findings = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok && res.value.found()) {
      const rep = res.value;
      findings.push({
        file: files[i],
        severity: rep.data().severity ?? null,
        summary: rep.summary(),
      });
    }
  }

  const flagged = findings.length;
  const total = files.length;
  const out = { findings, flagged_count: flagged, total_scanned: total };
  await cx.work.write("findings.json", `${TineJson.to_string_pretty(out)}\n`);
  console.log(`flagged=${flagged} total=${total}`);
}
