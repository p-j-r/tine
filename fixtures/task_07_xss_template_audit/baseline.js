async function run(cx) {
  const templates = await cx.repo.glob("templates/*.html");
  const handles = [];
  for (const t of templates) {
    const grant = (await cx.repo.file(t)).read_only();
    const task = Task.new(`Audit HTML template ${t} for XSS`)
      .budget_microusd(250_000)
      .profile("security")
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  let risks = 0;
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) {
        risks += 1;
        lines.push(`RISK ${templates[i]}: ${rep.summary()}`);
      } else {
        lines.push(`SAFE ${templates[i]}: ${rep.summary()}`);
      }
    }
  }
  await cx.work.write("xss_report.txt", `${lines.join("\n")}\n`);
  console.log(`templates=${templates.length} xss_risks=${risks}`);
}
