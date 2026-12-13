async function run(cx) {
  const logs = await cx.repo.glob("access/*.log");
  const re = TineRegex.new("^(GET|POST|PUT)\\s+(\\S+)\\s+(\\d{3})\\s+(\\d+)ms$");
  const byPath = {};
  let requests = 0;
  let errors5xx = 0;
  let maxMs = 0;

  for (const f of logs) {
    const text = await cx.repo.read_to_string(f);
    for (const line of text.split(/\r?\n/)) {
      const caps = re.captures(line);
      if (caps) {
        const rawP = (caps.as_str(2) ?? "/").replace(/^\/+/, "");
        const norm = TinePath.normalize(rawP);
        const status = parseInt(caps.as_str(3) ?? "0", 10);
        const ms = parseInt(caps.as_str(4) ?? "0", 10);
        requests += 1;
        if (status >= 500) errors5xx += 1;
        if (ms > maxMs) maxMs = ms;
        byPath[norm] = (byPath[norm] ?? 0) + 1;
      }
    }
  }
  const root = { by_path: byPath, errors_5xx: errors5xx, max_ms: maxMs, requests };
  await cx.work.write("traffic_report.json", `${TineJson.to_string(root)}\n`);
  console.log(`requests=${requests} errors_5xx=${errors5xx} max_ms=${maxMs}`);
}
