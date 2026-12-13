async function run(cx) {
  const baseFiles = await cx.repo.glob("base/*.conf");
  let insertions = 0;
  let deletions = 0;
  const entries = [];
  let allVerified = true;

  for (const bpath of baseFiles) {
    const name = TinePath.file_name(bpath) ?? "unknown";
    const tpath = TinePath.join("target", name);
    const oldText = await cx.repo.read_to_string(bpath);
    const newText = await cx.repo.read_to_string(tpath);
    const lines = TineDiff.diff_lines(oldText, newText);
    let ins = 0;
    let del = 0;
    for (const dl of lines) {
      if (dl.tag === "Insert") ins += 1;
      else if (dl.tag === "Delete") del += 1;
    }
    insertions += ins;
    deletions += del;
    const udiff = TineDiff.unified_diff(oldText, newText, bpath, tpath);
    const patched = TineDiff.apply_patch(oldText, udiff);
    const verified = patched === newText;
    if (!verified) allVerified = false;
    await cx.work.write(TinePath.join("applied", name), patched);
    entries.push({ deletions: del, file: name, insertions: ins, verified });
  }

  await cx.work.write("diff_report.json", `${TineJson.to_string({ all_verified: allVerified, entries })}\n`);
  console.log(`files=${baseFiles.length} insertions=${insertions} deletions=${deletions}`);
}
