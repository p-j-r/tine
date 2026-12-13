async function run(cx) {
  const re = TineRegex.new("^[A-Z][A-Z0-9_]*$");
  const defRows = TineCsv.parse_with_headers(await cx.repo.read_to_string("env/defaults.csv"));
  const overDoc = TineJson.parse(await cx.repo.read_to_string("overrides/prod.json"));
  const merged = {};
  let invalid = 0;

  for (const row of defRows) {
    const k = row.key ?? "";
    const v = row.value ?? "";
    if (re.is_match(k)) merged[k] = v;
    else invalid += 1;
  }
  for (const [k, v] of Object.entries(overDoc)) {
    if (re.is_match(k)) merged[k] = String(v ?? "");
    else invalid += 1;
  }

  const fingerprint = TineHash.sha256_str(TineJson.to_string(merged));
  const prefix = fingerprint.slice(0, 12);
  await cx.work.write("merged_env.json", `${TineJson.to_string({ env: merged, invalid, sha256: fingerprint })}\n`);
  console.log(`keys=${Object.keys(merged).length} invalid=${invalid} sha256_prefix=${prefix}`);
}
