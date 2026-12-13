async function run(cx) {
  const files = await cx.repo.glob("sales/*.csv");
  const totals = new Map();
  let anomalies = 0;
  let grandCents = 0;
  for (const f of files) {
    const rows = TineCsv.parse_with_headers(await cx.repo.read_to_string(f));
    for (const row of rows) {
      const sku = row.sku ?? "";
      const qty = parseInt(row.qty ?? "0", 10);
      const unit = parseInt(row.unit_cents ?? "0", 10);
      if (qty < 0) anomalies += 1;
      const delta = qty * unit;
      grandCents += delta;
      const cur = totals.get(sku) ?? [0, 0];
      totals.set(sku, [cur[0] + qty, cur[1] + delta]);
    }
  }
  const outRows = [["sku", "total_qty", "total_cents"]];
  for (const sku of Array.from(totals.keys()).sort()) {
    const [q, c] = totals.get(sku);
    outRows.push([sku, String(q), String(c)]);
  }
  await cx.work.write("reconciled.csv", TineCsv.to_csv(outRows));
  const summary = { anomalies, skus: totals.size, total_cents: grandCents };
  await cx.work.write("reconcile_summary.json", `${TineJson.to_string(summary)}\n`);
  console.log(`skus=${totals.size} anomalies=${anomalies} total_cents=${grandCents}`);
}
