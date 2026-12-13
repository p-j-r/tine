function normalizeAtom(s) {
  if (s.startsWith("0x") && s.length > 2 && /^[0-9a-fA-F]+$/.test(s.slice(2))) return "<HEX>";
  const core = s.endsWith("ms") ? s.slice(0, -2) : s;
  if (core.length > 0 && /^[0-9]+$/.test(core)) return s.endsWith("ms") ? "<NUM>ms" : "<NUM>";
  return s;
}

function normalizeToken(tok) {
  const idx = tok.indexOf("=");
  if (idx !== -1) return `${tok.slice(0, idx)}=${normalizeAtom(tok.slice(idx + 1))}`;
  return normalizeAtom(tok);
}

function clusterAndDedupLogs(lines, jaccardPct) {
  const prototypes = [];
  const templates = [];
  const counts = [];
  for (const line of lines) {
    const toks = line.trim().split(/\s+/).map(normalizeToken);
    const uniq = [];
    for (const t of toks) if (!uniq.includes(t)) uniq.push(t);
    let matched = -1;
    for (let i = 0; i < prototypes.length; i++) {
      const proto = prototypes[i];
      let common = 0;
      for (const t of uniq) if (proto.includes(t)) common += 1;
      const unionLen = uniq.length + proto.length - common;
      if (unionLen > 0 && common * 100 >= jaccardPct * unionLen) { matched = i; break; }
    }
    if (matched >= 0) counts[matched] += 1;
    else { templates.push(toks.join(" ")); prototypes.push(uniq); counts.push(1); }
  }
  const out = templates.map((t, i) => [t, counts[i]]);
  out.sort((a, b) => (b[1] !== a[1] ? b[1] - a[1] : a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return out;
}

async function run(cx) {
  const raw = await cx.repo.read_to_string("logs/events.log");
  const cfg = TineJson.parse(await cx.repo.read_to_string("logs/config.json"));
  const lines = raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const clusters = clusterAndDedupLogs(lines, cfg.jaccard_pct ?? 70);
  const topCount = clusters.length ? clusters[0][1] : 0;
  const arr = clusters.map(([template, count]) => ({ count, template }));
  await cx.work.write("log_clusters.json", `${TineJson.to_string({ clusters: arr, total_lines: lines.length })}\n`);
  console.log(`lines=${lines.length} clusters=${clusters.length} top_count=${topCount}`);
}
