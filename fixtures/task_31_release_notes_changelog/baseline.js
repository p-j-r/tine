async function run(cx) {
  const commits = TineJson.parse(await cx.repo.read_to_string("commits/log.json"));
  const prev = await cx.repo.read_to_string("tags/prev_manifest.txt");
  const curr = await cx.repo.read_to_string("tags/curr_manifest.txt");
  const re = TineRegex.new("^(feat|fix|perf)\\(([^)]+)\\):\\s+(.+)\\s+\\(#(\\d+)\\)$");

  const feats = [];
  const fixes = [];
  for (const c of commits) {
    const caps = re.captures(c.message ?? "");
    if (caps) {
      const kind = caps.as_str(1);
      const line = `- **${caps.as_str(2)}**: ${caps.as_str(3)} (#${caps.as_str(4)})`;
      if (kind === "feat") feats.push(line);
      else if (kind === "fix") fixes.push(line);
    }
  }

  let changes = 0;
  const diffLines = [];
  for (const d of TineDiff.diff_lines(prev, curr)) {
    const t = d.value.replace(/\n$/, "");
    if (d.tag === "Delete") { changes += 1; diffLines.push(`- removed: ${t}`); }
    else if (d.tag === "Insert") { changes += 1; diffLines.push(`- added: ${t}`); }
  }

  let md = "# Release Notes\n\n## Features\n";
  for (const f of feats) md += `${f}\n`;
  md += "\n## Fixes\n";
  for (const x of fixes) md += `${x}\n`;
  md += "\n## Manifest Diff\n";
  for (const dl of diffLines) md += `${dl}\n`;
  await cx.work.write("RELEASE_NOTES.md", md);
  console.log(`features=${feats.length} fixes=${fixes.length} manifest_changes=${changes}`);
}
