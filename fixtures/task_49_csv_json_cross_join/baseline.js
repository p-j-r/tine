function crossJoinAndRank(users, events, sweeps) {
  const scores = users.map(([, tier, base]) => {
    let s = base;
    for (const [seg, weight] of events) {
      s += seg === tier ? weight * 3 : weight;
    }
    return s;
  });
  const n = scores.length;
  for (let step = 0; step < sweeps; step++) {
    const prev = scores.slice();
    for (let i = 0; i < n; i++) {
      const neighbor = prev[(i + step + 1) % n];
      scores[i] += neighbor % 11;
    }
  }
  const ranked = users.map(([uid, tier], i) => [uid, tier, scores[i]]);
  ranked.sort((a, b) => (b[2] !== a[2] ? b[2] - a[2] : a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return ranked;
}

async function run(cx) {
  const urows = TineCsv.parse_with_headers(await cx.repo.read_to_string("data/users.csv"));
  const edoc = TineJson.parse(await cx.repo.read_to_string("data/events.json"));
  const users = urows.map((r) => [r.user_id, r.tier, parseInt(r.base_score, 10)]);
  const events = edoc.map((e) => [e.segment, Number(e.weight)]);
  const ranked = crossJoinAndRank(users, events, 25);
  const csvRows = [["user_id", "tier", "score"], ...ranked.map(([u, t, s]) => [u, t, String(s)])];
  await cx.work.write("ranked_users.csv", TineCsv.to_csv(csvRows));
  const top5 = ranked.slice(0, 5).map(([u, t, s]) => ({ score: s, tier: t, user_id: u }));
  await cx.work.write("top_5.json", `${TineJson.to_string({ top_5: top5 })}\n`);
  console.log(`users=${ranked.length} top_user=${ranked[0][0]} top_score=${ranked[0][2]}`);
}
