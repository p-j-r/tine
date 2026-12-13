async function run(cx) {
  const raw = await cx.repo.read_to_string("lint/clippy_output.txt");
  const rules = TineJson.parse(await cx.repo.read_to_string("lint/rules.json"));
  const re = TineRegex.new("^(warning|error)\\[(W\\d+|E\\d+)\\]:\\s+([^\\s:]+)");

  const rows = [];
  const corrIndices = [];
  const handles = [];

  for (const line of raw.split(/\r?\n/)) {
    const caps = re.captures(line);
    if (caps) {
      const code = caps.as_str(2) ?? "";
      const file = caps.as_str(3) ?? "";
      const bucket = rules[code] ?? "style";
      const idx = rows.length;
      if (bucket === "correctness") {
        handles.push(await cx.agents.spawn(Task.new(`Triage correctness lint ${code} in ${file}`).budget_microusd(200_000)));
        corrIndices.push(idx);
      }
      rows.push([code, file, bucket, "queued"]);
    }
  }

  const reports = await join_all(handles);
  for (let k = 0; k < reports.length; k++) {
    if (reports[k].ok) rows[corrIndices[k]][3] = reports[k].value.summary();
  }

  const csvRows = [["code", "file", "bucket", "note"], ...rows];
  await cx.work.write("lint_triage.csv", TineCsv.to_csv(csvRows));
  console.log(`warnings=${rows.length} correctness=${corrIndices.length}`);
}
