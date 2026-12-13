async function run(cx) {
  const events = await cx.repo.glob("k8s_events/*.json");
  const limits = TineJson.parse(await cx.repo.read_to_string("pod_limits/limits.json"));
  let oomTotal = 0;
  const urgentInfo = [];
  const handles = [];

  for (const p of events) {
    const ev = TineJson.parse(await cx.repo.read_to_string(p));
    if (ev.reason === "OOMKilled") {
      oomTotal += 1;
      const pod = ev.pod ?? "unknown";
      const restarts = Number(ev.restarts ?? 0);
      const lim = limits[pod] ?? "unknown";
      if (restarts >= 3) {
        handles.push(await cx.agents.spawn(Task.new(`Right-size OOMKilled pod ${pod} currently at ${lim} (${restarts} restarts)`).budget_microusd(200_000)));
        urgentInfo.push([pod, lim, restarts]);
      }
    }
  }

  const reports = await join_all(handles);
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const [pod, lim, restarts] = urgentInfo[i];
    if (reports[i].ok) {
      lines.push(`URGENT ${pod} (limit=${lim} restarts=${restarts}): ${reports[i].value.summary()}`);
    }
  }
  await cx.work.write("oom_triage.txt", `${lines.join("\n")}\n`);
  console.log(`oom_pods=${oomTotal} urgent=${urgentInfo.length}`);
}
