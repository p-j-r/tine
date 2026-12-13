async function run(cx) {
  const v1Files = await cx.repo.glob("schemas/v1/*.json");
  let drifted = 0;
  const entries = [];
  let fullPatch = "";
  for (const p1 of v1Files) {
    const name = TinePath.file_name(p1) ?? "unknown";
    const p2 = TinePath.join("schemas/v2", name);
    const c1 = TineJson.to_string_pretty(TineJson.parse(await cx.repo.read_to_string(p1)));
    const c2 = TineJson.to_string_pretty(TineJson.parse(await cx.repo.read_to_string(p2)));
    const h1 = TineHash.blake3_str(c1);
    const h2 = TineHash.blake3_str(c2);
    const changed = h1 !== h2;
    if (changed) {
      drifted += 1;
      fullPatch += TineDiff.unified_diff(`${c1}\n`, `${c2}\n`, p1, p2);
    }
    entries.push({ changed, schema: name, v1_blake3: h1, v2_blake3: h2 });
  }
  await cx.work.write("schema_drift.json", `${TineJson.to_string({ drifted, schemas: entries })}\n`);
  await cx.work.write("schema.patch", fullPatch);
  console.log(`schemas=${v1Files.length} drifted=${drifted}`);
}
