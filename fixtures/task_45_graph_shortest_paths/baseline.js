function computeShortestPaths(edges, queries, sweeps) {
  const nodeSet = new Set();
  for (const [u, v] of edges) { nodeSet.add(u); nodeSet.add(v); }
  for (const [u, v] of queries) { nodeSet.add(u); nodeSet.add(v); }
  const nodes = Array.from(nodeSet).sort();
  const idxMap = new Map();
  nodes.forEach((n, i) => idxMap.set(n, i));
  const n = nodes.length;
  const inf = 1e12;
  const dist = Array.from({ length: n }, (_, i) =>
    Array.from({ length: n }, (__, j) => (i === j ? 0 : inf))
  );
  for (const [u, v, w] of edges) {
    const iu = idxMap.get(u), iv = idxMap.get(v);
    if (w < dist[iu][iv]) dist[iu][iv] = w;
  }
  for (let s = 0; s < sweeps; s++) {
    for (let k = 0; k < n; k++) {
      for (let i = 0; i < n; i++) {
        const dik = dist[i][k];
        if (dik >= inf) continue;
        for (let j = 0; j < n; j++) {
          const dkj = dist[k][j];
          if (dkj < inf && dik + dkj < dist[i][j]) {
            dist[i][j] = dik + dkj;
          }
        }
      }
    }
  }
  return queries.map(([u, v]) => {
    const d = dist[idxMap.get(u)][idxMap.get(v)];
    return [u, v, d >= inf ? -1 : d];
  });
}

async function run(cx) {
  const edgeRows = TineCsv.parse_with_headers(await cx.repo.read_to_string("graph/edges.csv"));
  const queryRows = TineCsv.parse_with_headers(await cx.repo.read_to_string("graph/queries.csv"));
  const edges = edgeRows.map((r) => [r.src, r.dst, parseInt(r.weight, 10)]);
  const queries = queryRows.map((r) => [r.src, r.dst]);
  const results = computeShortestPaths(edges, queries, 10);
  let reachable = 0;
  let sumDist = 0;
  const answers = results.map(([u, v, d]) => {
    if (d >= 0) { reachable += 1; sumDist += d; }
    return { distance: d, dst: v, src: u };
  });
  await cx.work.write("graph_paths.json", `${TineJson.to_string({ answers, reachable, sum_dist: sumDist })}\n`);
  console.log(`queries=${results.length} reachable=${reachable} sum_dist=${sumDist}`);
}
