async function run(cx) {
  const files = await cx.repo.glob("issues/*.json");
  const pendingIndices = [];
  const handles = [];
  const rows = [];

  for (let idx = 0; idx < files.length; idx++) {
    const p = files[idx];
    const val = TineJson.parse(await cx.repo.read_to_string(p));
    const id = val.id ?? "unknown";
    const labels = Array.isArray(val.labels) ? val.labels : [];
    if (labels.length === 0) {
      const title = val.title ?? "";
      const grant = (await cx.repo.file(p)).read_only();
      const task = Task.new(`Classify unlabeled issue ${id}: ${title}`)
        .budget_microusd(200_000)
        .grant(grant);
      handles.push(await cx.agents.spawn(task));
      pendingIndices.push(idx);
      rows.push([id, "", ""]);
    } else {
      rows.push([id, val.component ?? "general", val.priority ?? "p2"]);
    }
  }

  const reports = await join_all(handles);
  for (let k = 0; k < reports.length; k++) {
    const rowIdx = pendingIndices[k];
    const res = reports[k];
    if (res.ok) {
      const data = res.value.data() ?? {};
      rows[rowIdx][1] = data.component ?? "general";
      rows[rowIdx][2] = data.priority ?? "p2";
    }
  }

  let p0 = 0;
  const csvRows = [["id", "component", "priority"]];
  for (const r of rows) {
    if (r[2] === "p0") p0 += 1;
    csvRows.push(r);
  }
  await cx.work.write("triaged_issues.csv", TineCsv.to_csv(csvRows));
  console.log(`triaged=${rows.length} p0=${p0}`);
}
