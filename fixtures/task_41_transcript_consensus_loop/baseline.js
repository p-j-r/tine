async function run(cx) {
  const initial = await cx.transcript.read();
  const curDoc = TineJson.parse(initial);
  const round = Number(curDoc.round ?? 0) + 1;

  const voteFiles = await cx.repo.glob("votes/*.json");
  const tally = new Map();
  for (const vf of voteFiles) {
    const vdoc = TineJson.parse(await cx.repo.read_to_string(vf));
    const cand = vdoc.candidate ?? "none";
    tally.set(cand, (tally.get(cand) ?? 0) + 1);
  }
  let winner = "none";
  let bestVotes = -1;
  for (const cand of Array.from(tally.keys()).sort()) {
    const cnt = tally.get(cand);
    if (cnt > bestVotes) { bestVotes = cnt; winner = cand; }
  }

  const ts = await cx.clock.now();
  const nextJson = TineJson.to_string({ leader: winner, round, updated_at: ts });
  const accepted = await cx.transcript.propose(nextJson);
  const persisted = await cx.transcript.read();
  const verdicts = await cx.judge.ask(persisted, ["Was consensus quorum reached?"]);

  const outObj = {
    accepted,
    leader: winner,
    quorum: verdicts.all_yes(),
    round,
    transcript: TineJson.parse(persisted),
  };
  await cx.work.write("consensus_state.json", `${TineJson.to_string(outObj)}\n`);
  console.log(`accepted=${accepted} round=${round} leader=${winner}`);
}
