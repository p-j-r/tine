async function run(cx) {
  const rel = (await cx.repo.subdir("release")).read_only();
  const manifest = await rel.read_to_string("manifest.json");
  const changelog = await rel.read_to_string("changelog.md");
  const state = `manifest=${manifest}\nchangelog=${changelog}`;
  const verdicts = await cx.judge.ask(state, [
    "Are all tests passing?",
    "Is the changelog complete?",
  ]);
  const ts = await cx.clock.now();
  const approved = verdicts.all_yes();
  const root = {
    approved,
    timestamp_ms: ts,
    verdicts: verdicts.items().map((v) => ({ answer: v.answer, question: v.question, reason: v.reason })),
  };
  await cx.work.write("release_gate.json", `${TineJson.to_string(root)}\n`);
  console.log(`approved=${approved} ts=${ts}`);
}
