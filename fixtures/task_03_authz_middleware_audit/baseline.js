async function run(cx) {
  const routes = await cx.repo.glob("routes/**/*.rs");
  const handles = [];
  for (const r of routes) {
    const grant = (await cx.repo.file(r)).read_only();
    const task = Task.new(`Audit RBAC authz in ${r}`)
      .budget_microusd(400_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let flagged = 0;
  let critical = 0;
  let md = "# Authz Middleware Audit\n\n| Route | Severity | Summary |\n|---|---|---|\n";
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      const sev = rep.data()?.severity ?? "none";
      if (rep.found()) {
        flagged += 1;
        if (sev === "critical") critical += 1;
      }
      md += `| ${routes[i]} | ${sev} | ${rep.summary()} |\n`;
    }
  }
  await cx.work.write("authz_report.md", md);
  console.log(`routes=${routes.length} flagged=${flagged} critical=${critical}`);
}
