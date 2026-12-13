async function run(cx) {
  const files = await cx.repo.glob("manifests/**/*.json");
  const csvRows = [["package", "version", "stem", "dep_count"]];
  const depCounts = {};
  for (const rawPath of files) {
    const norm = TinePath.normalize(rawPath);
    const stem = TinePath.file_stem(norm) ?? "unknown";
    const doc = TineJson.parse(await cx.repo.read_to_string(norm));
    const pkg = doc.package ?? "unknown";
    const ver = doc.version ?? "0.0.0";
    const deps = Array.isArray(doc.deps) ? doc.deps : [];
    for (const d of deps) {
      depCounts[d] = (depCounts[d] ?? 0) + 1;
    }
    csvRows.push([pkg, ver, stem, String(deps.length)]);
  }
  await cx.work.write("sbom_summary.csv", TineCsv.to_csv(csvRows));
  const root = { dependency_usage: depCounts, packages: files.length };
  await cx.work.write("sbom_rollup.json", `${TineJson.to_string(root)}\n`);
  console.log(`packages=${files.length} unique_deps=${Object.keys(depCounts).length}`);
}
