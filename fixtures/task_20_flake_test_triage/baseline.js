async function run(cx) {
  const runs = await cx.repo.glob("test_history/*.json");
  const stats = new Map();
  for (const p of runs) {
    const doc = TineJson.parse(await cx.repo.read_to_string(p));
    for (const [name, passed] of Object.entries(doc.results ?? {})) {
      const cur = stats.get(name) ?? [0, 0];
      if (passed) cur[0] += 1;
      else cur[1] += 1;
      stats.set(name, cur);
    }
  }

  const sortedNames = Array.from(stats.keys()).sort();
  const flakyNames = [];
  let solidFail = 0;
  const handles = [];
  for (const name of sortedNames) {
    const [p, f] = stats.get(name);
    if (p > 0 && f > 0) {
      handles.push(await cx.agents.spawn(Task.new(`Diagnose flaky test ${name} (pass=${p}, fail=${f})`).budget_microusd(200_000)));
      flakyNames.push(name);
    } else if (p === 0 && f > 0) {
      solidFail += 1;
    }
  }

  const reports = await join_all(handles);
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const name = flakyNames[i];
    const [p, f] = stats.get(name);
    if (reports[i].ok) {
      lines.push(`FLAKY ${name} (pass=${p} fail=${f}): ${reports[i].value.summary()}`);
    }
  }
  await cx.work.write("flaky_tests.txt", `${lines.join("\n")}\n`);
  console.log(`tests=${stats.size} flaky=${flakyNames.length} solid_fail=${solidFail}`);
}
