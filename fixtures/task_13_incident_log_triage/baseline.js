async function run(cx) {
  const logs = await cx.repo.glob("logs/*.log");
  const re = TineRegex.new("^(PANIC|ERROR|WARN|INFO)\\s+");
  const counts = {};
  const escalatePaths = [];
  const handles = [];

  for (const p of logs) {
    const text = await cx.repo.read_to_string(p);
    let needsTriage = false;
    for (const line of text.split(/\r?\n/)) {
      const caps = re.captures(line);
      if (caps) {
        const sev = caps.as_str(1);
        counts[sev] = (counts[sev] ?? 0) + 1;
        if (sev === "PANIC" || sev === "ERROR") needsTriage = true;
      }
    }
    if (needsTriage) {
      const cap = (await cx.repo.file(p)).read_only();
      const task = Task.new(`Triage incident log ${p}`)
        .budget_microusd(300_000)
        .grant(cap);
      handles.push(await cx.agents.spawn(task));
      escalatePaths.push(p);
    }
  }

  const reports = await join_all(handles);
  const escalations = [];
  for (let i = 0; i < reports.length; i++) {
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      escalations.push({
        log: escalatePaths[i],
        summary: rep.summary(),
        team: rep.data()?.team ?? null,
      });
    }
  }

  const panicN = counts.PANIC ?? 0;
  const errorN = counts.ERROR ?? 0;
  const root = { counts, escalations };
  await cx.work.write("triage_summary.json", `${TineJson.to_string(root)}\n`);
  console.log(`panic=${panicN} error=${errorN} escalated=${escalatePaths.length}`);
}
