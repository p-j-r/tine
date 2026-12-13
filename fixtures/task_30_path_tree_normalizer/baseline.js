async function run(cx) {
  const raw = await cx.repo.read_to_string("raw_paths.txt");
  const rules = TineJson.parse(await cx.repo.read_to_string("rules.json"));
  const pattern = rules.pattern ?? "**/*";
  const validSet = new Set();
  const rejected = [];

  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    try {
      validSet.add(TinePath.normalize(t));
    } catch (_) {
      rejected.push(t);
    }
  }

  const csvRows = [["path", "parent", "stem", "ext", "matches_pattern"]];
  let matched = 0;
  for (const p of Array.from(validSet).sort()) {
    const parent = TinePath.parent(p) ?? ".";
    const stem = TinePath.file_stem(p) ?? "";
    const ext = TinePath.extension(p) ?? "";
    const m = TinePath.glob_match(pattern, p);
    if (m) matched += 1;
    csvRows.push([p, parent, stem, ext, String(m)]);
  }
  await cx.work.write("clean_paths.csv", TineCsv.to_csv(csvRows));
  await cx.work.write("rejected_paths.txt", rejected.length ? `${rejected.join("\n")}\n` : "");
  console.log(`valid=${validSet.size} rejected=${rejected.length} matched=${matched}`);
}
