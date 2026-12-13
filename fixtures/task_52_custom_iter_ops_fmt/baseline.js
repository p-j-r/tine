async function run(cx) {
  const raw = await cx.repo.read_to_string("vectors.txt");
  const items = [];
  for (const line of raw.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    const parts = t.split(/\s+/);
    if (parts.length === 3) {
      items.push({ x: Number(parts[1]), y: Number(parts[2]) });
    }
  }
  let sx = 0;
  let sy = 0;
  const lines = [];
  for (const v of items) {
    sx += v.x;
    sy += v.y;
    const s = `(${v.x},${v.y})`;
    const padded = s.length >= 8 ? s : `${" ".repeat(8 - s.length)}${s}`;
    lines.push(`item=${padded} coords=(${v.x},${v.y})`);
  }
  lines.push(`sum=Vec2 { x: ${sx}, y: ${sy} } neg=(${-sx},${-sy}) delta=(${sx - 2},${sy - 3})`);
  const revFirst = items[items.length - 1];
  const revStr = `(${revFirst.x},${revFirst.y})`;
  lines.push(`count=${items.length} rev_first=${revStr}`);
  await cx.work.write("vec_report.txt", `${lines.join("\n")}\n`);
  console.log(`count=${items.length} sum=(${sx},${sy}) rev_first=${revStr}`);
}
