async function run(cx) {
  const sub = (await cx.repo.subdir("mirrors")).read_only();
  const entries = await sub.read_dir(".");
  const handles = [];
  for (const ent of entries) {
    if (ent.is_file) {
      const cap = (await sub.file(ent.name)).read_only();
      handles.push(await cx.agents.spawn(Task.new(`Verify mirror ${ent.name}`).budget_microusd(200_000).grant(cap)));
    }
  }
  const [firstIdx, firstRep, remaining] = await join_any(handles);
  const rest = await join_all(remaining);
  let totalOk = firstRep.ok() ? 1 : 0;
  const summaries = [firstRep.summary()];
  for (const res of rest) {
    if (res.ok) {
      if (res.value.ok()) totalOk += 1;
      summaries.push(res.value.summary());
    }
  }
  const root = { first_index: firstIdx, first_summary: firstRep.summary(), summaries, total_ok: totalOk };
  await cx.work.write("race_result.json", `${TineJson.to_string(root)}\n`);
  console.log(`first=${firstRep.summary()} total_ok=${totalOk}`);
}
