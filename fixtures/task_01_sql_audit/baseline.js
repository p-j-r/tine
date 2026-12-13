async function run(cx) {
  const modules = await cx.repo.glob("src/**/*.rs");
  const handles = [];
  for (const m of modules) {
    const grant = (await cx.repo.file(m)).read_only();
    const task = Task.new(`Audit ${m} for unsafe SQL`)
      .budget_microusd(500_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let flagged = 0;
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const modulePath = modules[i];
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) {
        flagged += 1;
        lines.push(`FLAGGED ${modulePath}: ${rep.summary()}`);
      } else {
        lines.push(`CLEAN ${modulePath}: ${rep.summary()}`);
      }
    } else {
      lines.push(`ERROR ${modulePath}: ${res.error}`);
    }
  }
  lines.push(`${flagged} of ${modules.length} modules flagged`);
  await cx.work.write("audit_summary.txt", `${lines.join("\n")}\n`);
  console.log(`${flagged} of ${modules.length} modules flagged`);
}
