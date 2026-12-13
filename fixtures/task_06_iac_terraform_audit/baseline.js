async function run(cx) {
  const tfFiles = await cx.repo.glob("infra/*.tf");
  const handles = [];
  for (const f of tfFiles) {
    const grant = (await cx.repo.file(f)).read_only();
    const task = Task.new(`Audit Terraform policy in ${f}`)
      .budget_microusd(300_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
  }
  const reports = await join_all(handles);
  const violations = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok && res.value.found()) {
      const rep = res.value;
      violations.push({
        file: tfFiles[i],
        rule: rep.data()?.rule ?? null,
        summary: rep.summary(),
      });
    }
  }
  const root = { scanned: tfFiles.length, violations };
  await cx.work.write("iac_findings.json", `${TineJson.to_string(root)}\n`);
  console.log(`tf_files=${tfFiles.length} violations=${violations.length}`);
}
