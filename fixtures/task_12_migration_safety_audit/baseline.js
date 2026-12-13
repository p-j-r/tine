async function run(cx) {
  const migrations = await cx.repo.glob("migrations/*.sql");
  const handles = [];
  for (const m of migrations) {
    const grant = (await cx.repo.file(m)).read_only();
    const task = Task.new(`Audit SQL migration safety for ${m}`)
      .budget_microusd(250_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let unsafeCount = 0;
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) {
        unsafeCount += 1;
        lines.push(`UNSAFE ${migrations[i]}: ${rep.summary()}`);
      } else {
        lines.push(`SAFE ${migrations[i]}: ${rep.summary()}`);
      }
    }
  }
  await cx.work.write("migration_audit.txt", `${lines.join("\n")}\n`);
  console.log(`unsafe_migrations=${unsafeCount} of ${migrations.length}`);
}
