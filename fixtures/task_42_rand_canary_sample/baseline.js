async function run(cx) {
  const sub = (await cx.repo.subdir("shards")).read_only();
  const entries = await sub.read_dir(".");
  const shards = entries.filter((e) => e.is_file).map((e) => e.name);
  await cx.rand.shuffle(shards);
  const port = await cx.rand.range(8000, 9000);
  const ts = await cx.clock.now();

  const selected = shards.slice(0, 2);
  const handles = [];
  for (const s of selected) {
    const cap = (await sub.file(s)).read_only();
    handles.push(await cx.agents.spawn(Task.new(`Probe canary ${s} on port ${port}`).budget_microusd(200_000).grant(cap)));
  }

  const reports = await join_all(handles);
  const probes = [];
  for (let i = 0; i < reports.length; i++) {
    if (reports[i].ok) {
      probes.push({ shard: selected[i], summary: reports[i].value.summary() });
    }
  }
  const root = { port, probes, selected, timestamp_ms: ts };
  await cx.work.write("canary_plan.json", `${TineJson.to_string(root)}\n`);
  console.log(`port=${port} selected=${selected[0]},${selected[1]}`);
}
