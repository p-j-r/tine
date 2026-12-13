async function run(cx) {
  const rawMsgs = await cx.repo.read_to_string("dlq/messages.jsonl");
  const policyDoc = TineJson.parse(await cx.repo.read_to_string("dlq/retry_policy.json"));
  const retryable = new Set(policyDoc.retryable ?? []);
  const counts = {};
  let total = 0;

  for (const line of rawMsgs.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    const msg = TineJson.parse(t);
    const code = msg.error_code ?? "UNKNOWN";
    counts[code] = (counts[code] ?? 0) + 1;
    total += 1;
  }

  const poisonCodes = [];
  const handles = [];
  for (const code of Object.keys(counts).sort()) {
    if (!retryable.has(code)) {
      handles.push(await cx.agents.spawn(Task.new(`Triage poison-pill DLQ error_code ${code} (count=${counts[code]})`).budget_microusd(200_000)));
      poisonCodes.push(code);
    }
  }

  const reports = await join_all(handles);
  const poison = [];
  for (let i = 0; i < reports.length; i++) {
    if (reports[i].ok) {
      const rep = reports[i].value;
      const code = poisonCodes[i];
      poison.push({
        action: rep.data()?.action ?? null,
        count: counts[code],
        error_code: code,
        summary: rep.summary(),
      });
    }
  }
  await cx.work.write("dlq_triage.json", `${TineJson.to_string({ counts, poison_pills: poison })}\n`);
  console.log(`messages=${total} poison_groups=${poisonCodes.length}`);
}
