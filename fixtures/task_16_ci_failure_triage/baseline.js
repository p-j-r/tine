async function run(cx) {
  const logs = await cx.repo.glob("ci_runs/*.log");
  const reCompile = TineRegex.new("error\\[E\\d+\\]");
  const reTimeout = TineRegex.new("(timed out|exceeded deadline)");
  const reAssert = TineRegex.new("assertion .* failed");

  const categories = [];
  const spawnIndices = [];
  const handles = [];

  for (let idx = 0; idx < logs.length; idx++) {
    const p = logs[idx];
    const body = await cx.repo.read_to_string(p);
    let cat = "flaky_infra";
    if (reCompile.is_match(body)) cat = "compile_error";
    else if (reTimeout.is_match(body)) cat = "timeout";
    else if (reAssert.is_match(body)) cat = "assertion_failure";
    categories.push(cat);
    if (cat === "assertion_failure" || cat === "flaky_infra") {
      const grant = (await cx.repo.file(p)).read_only();
      const task = Task.new(`Diagnose ${cat} in ${p}`)
        .budget_microusd(250_000)
        .grant(grant);
      handles.push(await cx.agents.spawn(task));
      spawnIndices.push(idx);
    }
  }

  const reports = await join_all(handles);
  const notes = new Array(logs.length).fill("static classification");
  for (let k = 0; k < reports.length; k++) {
    if (reports[k].ok) notes[spawnIndices[k]] = reports[k].value.summary();
  }

  const lines = logs.map((p, i) => `${p} [${categories[i]}]: ${notes[i]}`);
  await cx.work.write("ci_triage.txt", `${lines.join("\n")}\n`);
  console.log(`runs=${logs.length} agents_invoked=${spawnIndices.length}`);
}
