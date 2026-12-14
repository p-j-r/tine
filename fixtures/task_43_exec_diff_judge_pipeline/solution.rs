use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let sub = cx.repo.subdir("proposed").await?.read_only();
    let base = sub.read_to_string("base.rs").await?;
    let patch = sub.read_to_string("fix.patch").await?;
    let patched = tine_std::diff::apply_patch(&base, &patch)?;
    cx.work.create_dir_all("patched").await?;
    cx.work.write("patched/lib.rs", &patched).await?;

    let lint = cx
        .exec
        .run("tine-lint check", Some(ExecOpts::new().timeout_ms(15_000)))
        .await?;
    let tests = cx
        .exec
        .run(
            "cargo test --smoke",
            Some(ExecOpts::new().timeout_ms(30_000)),
        )
        .await?;
    let lint_ok = lint.success();
    let tests_ok = tests.success();

    let state = format!(
        "lint_ok={lint_ok} tests_ok={tests_ok} patched_len={}",
        patched.len()
    );
    let resp = cx
        .judge
        .ask(
            JsonValue::String(state),
            vec![JudgeQuestion::noul(
                "patch",
                "Is the patch verified for landing?",
            )],
            None,
        )
        .await?;
    let verdict = resp.all_yes();

    let mut root = BTreeMap::new();
    root.insert("lint_ok".to_string(), JsonValue::Bool(lint_ok));
    root.insert("tests_ok".to_string(), JsonValue::Bool(tests_ok));
    root.insert("verdict".to_string(), JsonValue::Bool(verdict));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("pipeline_verdict.json", &js).await?;
    println!("lint_ok={lint_ok} tests_ok={tests_ok} verdict={verdict}");
    Ok(())
}
