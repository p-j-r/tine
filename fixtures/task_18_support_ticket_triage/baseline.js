async function run(cx) {
  const files = await cx.repo.glob("tickets/*.json");
  const rows = [];
  const escalateIdx = [];
  const handles = [];

  for (let i = 0; i < files.length; i++) {
    const p = files[i];
    const doc = TineJson.parse(await cx.repo.read_to_string(p));
    const tid = doc.ticket_id ?? "TKT-0";
    const cat = doc.category ?? "feature";
    const sla = cat === "outage" ? 1 : cat === "auth" ? 4 : cat === "billing" ? 12 : 48;
    if (cat === "outage") {
      const grant = (await cx.repo.file(p)).read_only();
      const task = Task.new(`Escalate outage ticket ${tid}`)
        .budget_microusd(200_000)
        .grant(grant);
      handles.push(await cx.agents.spawn(task));
      escalateIdx.push(i);
    }
    rows.push([sla, tid, cat, "standard-queue"]);
  }

  const reports = await join_all(handles);
  for (let k = 0; k < reports.length; k++) {
    if (reports[k].ok) rows[escalateIdx[k]][3] = reports[k].value.summary();
  }

  rows.sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  const csvRows = [["ticket_id", "category", "sla_hours", "escalation_note"]];
  for (const [sla, tid, cat, note] of rows) {
    csvRows.push([tid, cat, String(sla), note]);
  }
  await cx.work.write("ticket_queue.csv", TineCsv.to_csv(csvRows));
  console.log(`tickets=${rows.length} escalated=${escalateIdx.length}`);
}
