async function run(cx) {
  const configs = await cx.repo.glob("services/*.toml");
  const handles = [];
  for (const c of configs) {
    const grant = (await cx.repo.file(c)).read_only();
    const task = Task.new(`Audit rate limits in ${c}`)
      .budget_microusd(250_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let flagged = 0;
  const results = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) flagged += 1;
      results.push({
        flagged: rep.found(),
        rpm: rep.data()?.rpm ?? null,
        service: configs[i],
        summary: rep.summary(),
      });
    }
  }
  const root = { flagged, services: results };
  await cx.work.write("gateway_audit.json", `${TineJson.to_string(root)}\n`);
  console.log(`services_flagged=${flagged}/${configs.length}`);
}
