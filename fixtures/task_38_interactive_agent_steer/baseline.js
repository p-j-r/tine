async function run(cx) {
  const reqCap = (await cx.repo.file("spec/requirements.txt")).read_only();
  const task = Task.new(`Draft rollout plan from ${reqCap.path()}`)
    .budget_microusd(400_000)
    .grant(reqCap);
  const handle = await cx.agents.spawn(task);
  const constraints = await cx.repo.read_to_string("spec/constraints.txt");
  await cx.agents.send(handle, `Apply constraints:\n${constraints}`);
  const rep = await cx.agents.wait(handle);
  const body = `status=${rep.status()}\nsummary=${rep.summary()}\ntext=${rep.text()}\n`;
  await cx.work.write("steered_result.txt", body);
  console.log(`status=${rep.status()} ok=${rep.ok()}`);
}
