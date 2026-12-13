async function run(cx) {
  const rows = TineCsv.parse_with_headers(await cx.repo.read_to_string("coverage/report.csv"));
  const meta = TineJson.parse(await cx.repo.read_to_string("modules/meta.json"));
  const minPct = Number(meta.min_pct ?? 80);
  const dirs = new Map();

  for (const r of rows) {
    const f = r.file ?? "";
    if (!TinePath.glob_match("src/**/*.rs", f)) continue;
    TinePath.file_stem(f);
    const dir = TinePath.parent(f) ?? ".";
    const cov = parseInt(r.covered ?? "0", 10);
    const tot = parseInt(r.total ?? "0", 10);
    const cur = dirs.get(dir) ?? [0, 0];
    dirs.set(dir, [cur[0] + cov, cur[1] + tot]);
  }

  const csvRows = [["dir", "covered", "total", "pct"]];
  const low = [];
  for (const dir of Array.from(dirs.keys()).sort()) {
    const [cov, tot] = dirs.get(dir);
    const pct = tot > 0 ? Math.trunc((cov * 100) / tot) : 0;
    csvRows.push([dir, String(cov), String(tot), String(pct)]);
    if (pct < minPct) low.push(dir);
  }
  await cx.work.write("coverage_summary.csv", TineCsv.to_csv(csvRows));
  await cx.work.write("low_coverage.json", `${TineJson.to_string({ below_threshold: low, threshold: minPct })}\n`);
  console.log(`dirs=${dirs.size} below_80=${low.length}`);
}
