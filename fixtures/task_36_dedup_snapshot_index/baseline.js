async function run(cx) {
  const files = await cx.repo.glob("snapshots/**/*.json");
  const groups = new Map();
  for (const p of files) {
    const canon = TineJson.to_string(TineJson.parse(await cx.repo.read_to_string(p)));
    const b3 = TineHash.blake3_str(canon);
    const sha = TineHash.sha256_str(canon);
    if (!groups.has(b3)) groups.set(b3, { sha, paths: [p] });
    else groups.get(b3).paths.push(p);
  }
  const keys = Array.from(groups.keys()).sort();
  const csvRows = [["blake3", "sha256", "first_path", "count"]];
  const items = [];
  for (const k of keys) {
    const { sha, paths } = groups.get(k);
    csvRows.push([k, sha, paths[0], String(paths.length)]);
    items.push({ blake3: k, paths, sha256: sha });
  }
  const unique = keys.length;
  const dups = files.length - unique;
  await cx.work.write("dedup_index.json", `${TineJson.to_string({ duplicates: dups, groups: items, unique })}\n`);
  await cx.work.write("unique_records.csv", TineCsv.to_csv(csvRows));
  console.log(`snapshots=${files.length} unique=${unique} duplicates=${dups}`);
}
