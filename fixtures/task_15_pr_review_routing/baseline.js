async function run(cx) {
  const files = await cx.repo.glob("prs/*.json");
  const routes = [];
  const pending = [];
  const handles = [];

  for (let idx = 0; idx < files.length; idx++) {
    const p = files[idx];
    const doc = TineJson.parse(await cx.repo.read_to_string(p));
    const pr = doc.pr ?? "unknown";
    const changed = Array.isArray(doc.files) ? doc.files : [];
    const hasSql = changed.some((f) => String(f).endsWith(".sql"));
    if (hasSql) {
      routes.push([pr, "database"]);
    } else {
      const grant = (await cx.repo.file(p)).read_only();
      const task = Task.new(`Route reviewer for ${pr}`)
        .budget_microusd(200_000)
        .grant(grant);
      handles.push(await cx.agents.spawn(task));
      pending.push(idx);
      routes.push([pr, ""]);
    }
  }

  const reports = await join_all(handles);
  for (let k = 0; k < reports.length; k++) {
    const res = reports[k];
    if (res.ok) {
      routes[pending[k]][1] = res.value.data()?.reviewer ?? "core";
    }
  }

  let dbCount = 0;
  const items = [];
  for (const [pr, rev] of routes) {
    if (rev === "database") dbCount += 1;
    items.push({ pr, reviewer: rev });
  }
  await cx.work.write("pr_routing.json", `${TineJson.to_string({ routing: items })}\n`);
  console.log(`prs=${routes.length} database=${dbCount}`);
}
