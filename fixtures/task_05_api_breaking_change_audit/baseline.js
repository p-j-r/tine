async function run(cx) {
  const specs = await cx.repo.glob("specs/*.json");
  const metaList = [];
  const handles = [];
  for (const p of specs) {
    const raw = await cx.repo.read_to_string(p);
    const doc = TineJson.parse(raw);
    const service = doc.service ?? "unknown";
    const version = doc.version ?? "0.0.0";
    const grant = (await cx.repo.file(p)).read_only();
    const task = Task.new(`Check API compatibility for ${service} ${version} (${p})`)
      .budget_microusd(400_000)
      .grant(grant);
    handles.push(await cx.agents.spawn(task));
    metaList.push([p, service, version]);
  }
  const reports = await join_all(handles);
  let compatible = 0;
  let breaking = 0;
  const lines = [];
  for (let i = 0; i < reports.length; i++) {
    const [, service, version] = metaList[i];
    const res = reports[i];
    if (res.ok) {
      const rep = res.value;
      if (rep.found()) {
        breaking += 1;
        lines.push(`BREAKING ${service} ${version}: ${rep.summary()}`);
      } else {
        compatible += 1;
        lines.push(`COMPATIBLE ${service} ${version}: ${rep.summary()}`);
      }
    }
  }
  await cx.work.write("breaking_changes.txt", `${lines.join("\n")}\n`);
  console.log(`compatible=${compatible} breaking=${breaking}`);
}
