async function run(cx) {
  const files = await cx.repo.glob("metrics/*.json");
  const regressed = [];
  const handles = [];
  for (const p of files) {
    const doc = TineJson.parse(await cx.repo.read_to_string(p));
    const svc = doc.service ?? "unknown";
    if (doc.canary_p99_ms * 100 > doc.baseline_p99_ms * 125 || doc.canary_err_bps > doc.baseline_err_bps + 50) {
      const grant = (await cx.repo.file(p)).read_only();
      handles.push(await cx.agents.spawn(Task.new(`Triage canary regression in ${svc}`).budget_microusd(250_000).grant(grant)));
      regressed.push(svc);
    }
  }
  const reports = await join_all(handles);
  const details = [];
  for (let i = 0; i < reports.length; i++) {
    if (reports[i].ok) {
      const rep = reports[i].value;
      details.push({
        cause: rep.data()?.cause ?? null,
        service: regressed[i],
        summary: rep.summary(),
      });
    }
  }
  const decision = regressed.length === 0 ? "promote" : "rollback";
  await cx.work.write("canary_decision.json", `${TineJson.to_string({ decision, regressions: details })}\n`);
  console.log(`decision=${decision} regressions=${regressed.length}`);
}
