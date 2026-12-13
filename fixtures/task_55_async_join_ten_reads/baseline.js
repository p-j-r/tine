async function run(cx) {
  const paths = await cx.repo.glob("items/*.txt");
  const pairs = await Promise.all(
    paths.map(async (p) => {
      const txt = await cx.repo.read_to_string(p);
      const meta = await cx.repo.metadata(p);
      return [txt.trim(), meta.len];
    })
  );
  const items = [];
  let totalBytes = 0;
  for (const [txt, len] of pairs) {
    items.push(txt);
    totalBytes += len;
  }
  const first = items.length ? items[0] : "";
  const last = items.length ? items[items.length - 1] : "";
  const out = {
    first,
    items,
    last,
    reads: paths.length,
    total_bytes: totalBytes,
  };
  await cx.work.write("join_summary.json", `${TineJson.to_string(out)}\n`);
  console.log(`reads=${paths.length} total_bytes=${totalBytes} first=${first} last=${last}`);
}
