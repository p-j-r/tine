async function run(cx) {
  const paths = await cx.repo.glob("packages/*/manifest.json");
  const pkgs = [];
  const handles = [];
  for (const p of paths) {
    const val = TineJson.parse(await cx.repo.read_to_string(p));
    const name = val.name ?? "unknown";
    const license = val.license ?? "UNKNOWN";
    const grant = (await cx.repo.file(p)).read_only();
    const task = Task.new(`Audit license ${license} for package ${name}`)
      .budget_microusd(200_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
    pkgs.push([name, license]);
  }
  const reports = await join_all(handles);
  const rows = [["package", "license", "compliant", "summary"]];
  let noncompliant = 0;
  for (let i = 0; i < reports.length; i++) {
    const [name, license] = pkgs[i];
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      const compliant = !rep.found();
      if (!compliant) noncompliant += 1;
      rows.push([name, license, String(compliant), rep.summary()]);
    }
  }
  await cx.work.write("license_audit.csv", TineCsv.to_csv(rows));
  console.log(`noncompliant=${noncompliant} of ${pkgs.length}`);
}
