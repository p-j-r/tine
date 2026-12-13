async function run(cx) {
  const expectedRows = TineCsv.parse_with_headers(await cx.repo.read_to_string("expected_checksums.csv"));
  const expected = new Map();
  for (const r of expectedRows) expected.set(r.path, r.sha256);

  const artifacts = await cx.repo.glob("artifacts/**/*");
  let verified = 0;
  let mismatched = 0;
  const records = [];
  for (const p of artifacts) {
    const content = await cx.repo.read_to_string(p);
    const sha = TineHash.sha256_str(content);
    const b3 = TineHash.blake3_str(content);
    const fname = TinePath.file_name(p) ?? "";
    const ext = TinePath.extension(p) ?? "";
    const ok = expected.get(p) === sha;
    if (ok) verified += 1; else mismatched += 1;
    records.push({ blake3: b3, ext, file_name: fname, matched: ok, path: p, sha256: sha });
  }
  await cx.work.write("manifest_verified.json", `${TineJson.to_string({ mismatched, records, verified })}\n`);
  console.log(`verified=${verified} mismatched=${mismatched}`);
}
