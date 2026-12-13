async function run(cx) {
  const manifests = await cx.repo.glob("deploy/*.yaml");
  const handles = [];
  for (const m of manifests) {
    const grant = (await cx.repo.file(m)).read_only();
    const task = Task.new(`Audit k8s manifest ${m}`)
      .budget_microusd(350_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let flagged = 0;
  let totalIssues = 0;
  const entries = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) flagged += 1;
      const issues = Array.isArray(rep.data()?.issues) ? rep.data().issues : [];
      totalIssues += issues.length;
      entries.push({
        found: rep.found(),
        issues,
        manifest: manifests[i],
        summary: rep.summary(),
      });
    }
  }
  const root = { entries, flagged, total_issues: totalIssues };
  await cx.work.write("k8s_audit.json", `${TineJson.to_string(root)}\n`);
  console.log(`manifests=${manifests.length} flagged=${flagged} total_issues=${totalIssues}`);
}
