async function run(cx) {
  const sub = (await cx.repo.subdir("proposed")).read_only();
  const base = await sub.read_to_string("base.rs");
  const patch = await sub.read_to_string("fix.patch");
  const patched = TineDiff.apply_patch(base, patch);
  await cx.work.create_dir_all("patched");
  await cx.work.write("patched/lib.rs", patched);

  const lint = await cx.exec.run("tine-lint check", 15);
  const tests = await cx.exec.run("cargo test --smoke", 30);
  const lintOk = lint.success();
  const testsOk = tests.success();

  const state = `lint_ok=${lintOk} tests_ok=${testsOk} patched_len=${patched.length}`;
  const verdicts = await cx.judge.ask(state, ["Is the patch verified for landing?"]);
  const verdict = verdicts.all_yes();
  await cx.work.write("pipeline_verdict.json", `${TineJson.to_string({ lint_ok: lintOk, tests_ok: testsOk, verdict })}\n`);
  console.log(`lint_ok=${lintOk} tests_ok=${testsOk} verdict=${verdict}`);
}
