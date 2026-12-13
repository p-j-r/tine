async function run(cx) {
  let attempts = 1;
  let finalRes = await cx.exec.run("cargo test --attempt 1", 30);
  let fixSummary = "none";

  if (!finalRes.success()) {
    const cap = (await cx.repo.file("src/parser.rs")).read_only();
    const task = Task.new(`Fix failing test in src/parser.rs: ${finalRes.stderr}`)
      .budget_microusd(500_000)
      .grant(cap);
    const handle = await cx.agents.spawn(task);
    const rep = await cx.agents.wait(handle);
    fixSummary = rep.summary();
    attempts += 1;
    finalRes = await cx.exec.run("cargo test --attempt 2", 30);
  }

  const state = `exit_code=${finalRes.exit_code} stdout=${finalRes.stdout} fix=${fixSummary}`;
  const verdicts = await cx.judge.ask(state, ["Is the branch ready to merge?"]);
  const passed = finalRes.success() && verdicts.all_yes();
  const root = {
    attempts,
    fix_summary: fixSummary,
    judge_ready: verdicts.all_yes(),
    passed: finalRes.success(),
  };
  await cx.work.write("ci_retry_report.json", `${TineJson.to_string(root)}\n`);
  console.log(`attempts=${attempts} passed=${passed}`);
}
