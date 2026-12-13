async function run(cx) {
  const patches = await cx.repo.glob("patches/*.patch");
  const receipts = [];
  for (const pp of patches) {
    const stem = TinePath.file_stem(pp) ?? "unknown";
    const base = await cx.repo.read_to_string(`src/${stem}.txt`);
    const patch = await cx.repo.read_to_string(pp);
    const patched = TineDiff.apply_patch(base, patch);
    const outRel = `patched/${stem}.txt`;
    await cx.work.write(outRel, patched);
    receipts.push({
      blake3: TineHash.blake3_str(patched),
      file: outRel,
      sha256: TineHash.sha256_str(patched),
    });
  }
  await cx.work.write("bundle_receipt.json", `${TineJson.to_string({ files: receipts })}\n`);
  console.log(`patched=${patches.length}`);
}
