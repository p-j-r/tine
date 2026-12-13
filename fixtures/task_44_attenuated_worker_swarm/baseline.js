async function run(cx) {
  const sub = (await cx.repo.subdir("modules")).read_only();
  const entries = await sub.read_dir(".");
  const handles = [];
  for (const ent of entries) {
    if (ent.is_file) {
      const cap = (await sub.file(ent.name)).read_only();
      handles.push(await cx.agents.spawn(Task.new(`Inspect module ${ent.name}`).budget_microusd(250_000).grant(cap)));
    }
  }
  if (handles.length > 0) {
    await cx.agents.send(handles[0], "prioritize deterministic bounds");
  }
  const total = handles.length;
  const [, firstRep, remaining] = await join_any(handles);
  const rest = await join_all(remaining);
  const summaries = [firstRep.summary()];
  for (const r of rest) {
    if (r.ok) summaries.push(r.value.summary());
  }

  const curDoc = TineJson.parse(await cx.transcript.read());
  const epoch = Number(curDoc.epoch ?? 0) + 1;
  const ts = await cx.clock.now();
  const proposalAccepted = await cx.transcript.propose(TineJson.to_string({ epoch, updated_at: ts }));

  const root = { proposal_accepted: proposalAccepted, summaries, timestamp_ms: ts, workers: total };
  await cx.work.write("swarm_coordination.json", `${TineJson.to_string(root)}\n`);
  console.log(`workers=${total} proposal_accepted=${proposalAccepted}`);
}
