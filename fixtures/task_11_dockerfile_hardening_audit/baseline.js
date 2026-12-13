async function run(cx) {
  const files = await cx.repo.glob("containers/*/Dockerfile");
  const handles = [];
  for (const f of files) {
    const grant = (await cx.repo.file(f)).read_only();
    const task = Task.new(`Audit Dockerfile hardening for ${f}`)
      .budget_microusd(300_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let flagged = 0;
  let totalFailed = 0;
  const items = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) flagged += 1;
      const failed = Number(rep.data()?.checks_failed ?? 0);
      totalFailed += failed;
      items.push({
        checks_failed: failed,
        file: files[i],
        flagged: rep.found(),
        summary: rep.summary(),
      });
    }
  }
  const root = { containers: items, total_failed_checks: totalFailed };
  await cx.work.write("container_audit.json", `${TineJson.to_string(root)}\n`);
  console.log(`dockerfiles_flagged=${flagged} of ${files.length}`);
}
