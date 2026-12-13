async function run(cx) {
  const alertsDoc = TineJson.parse(await cx.repo.read_to_string("alerts/dependabot.json"));
  const sbomDoc = TineJson.parse(await cx.repo.read_to_string("repo_sbom.json"));
  const alerts = alertsDoc.alerts ?? [];

  const actionableMeta = [];
  let ignored = 0;
  const handles = [];

  for (const a of alerts) {
    const scope = sbomDoc.packages?.[a.package] ?? "dev";
    if (scope === "runtime" && (a.severity === "critical" || a.severity === "high")) {
      const task = Task.new(`Plan upgrade for ${a.cve} affecting runtime package ${a.package} (${a.severity})`)
        .budget_microusd(250_000);
      handles.push(await cx.agents.spawn(task));
      actionableMeta.push([a.cve, a.package, a.severity]);
    } else {
      ignored += 1;
    }
  }

  const reports = await join_all(handles);
  const actions = [];
  for (let i = 0; i < reports.length; i++) {
    if (reports[i].ok) {
      const rep = reports[i].value;
      const [cve, pkg, sev] = actionableMeta[i];
      actions.push({
        cve,
        fix_version: rep.data()?.fix_version ?? null,
        package: pkg,
        severity: sev,
        summary: rep.summary(),
      });
    }
  }
  await cx.work.write("cve_triage.json", `${TineJson.to_string({ actions, ignored })}\n`);
  console.log(`actionable=${actionableMeta.length} ignored=${ignored}`);
}
