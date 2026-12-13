function levenshtein(a, b) {
  const n = a.length, m = b.length;
  let prev = Array.from({ length: m + 1 }, (_, j) => j);
  let curr = new Array(m + 1).fill(0);
  for (let i = 1; i <= n; i++) {
    curr[0] = i;
    for (let j = 1; j <= m; j++) {
      const cost = a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1;
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost);
    }
    const tmp = prev; prev = curr; curr = tmp;
  }
  return prev[m];
}

function scoreEditDistanceMatrix(targets, candidates, passes) {
  const out = [];
  for (const t of targets) {
    let bestCand = "";
    let bestDist = Infinity;
    for (const c of candidates) {
      let d = 0;
      for (let p = 0; p < passes; p++) d = levenshtein(t, c);
      if (d < bestDist || (d === bestDist && c < bestCand)) {
        bestDist = d;
        bestCand = c;
      }
    }
    out.push([t, bestCand, bestDist]);
  }
  return out;
}

async function run(cx) {
  const targets = (await cx.repo.read_to_string("corpus/targets.txt")).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const candidates = (await cx.repo.read_to_string("corpus/candidates.txt")).split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  const alignments = scoreEditDistanceMatrix(targets, candidates, 3);
  let totalDist = 0;
  const rows = [["target", "best_candidate", "distance"]];
  for (const [t, c, d] of alignments) {
    totalDist += d;
    rows.push([t, c, String(d)]);
  }
  await cx.work.write("alignment_scores.csv", TineCsv.to_csv(rows));
  console.log(`targets=${alignments.length} total_dist=${totalDist}`);
}
