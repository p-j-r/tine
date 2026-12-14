use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut attempts = 1i64;
    let first = cx
        .exec
        .run("cargo test --attempt 1", Some(ExecOpts::new().timeout_ms(30_000)))
        .await?;
    let mut final_res = first;
    let mut fix_summary = String::from("none");

    if !final_res.success() {
        let cap = cx.repo.file("src/parser.rs").await?.read_only();
        let task = Task::new(format!("Fix failing test in src/parser.rs: {}", final_res.output))
            .budget_microusd(500_000)
            .grant(cap);
        let handle = cx.agents.spawn(task).await?;
        let rep = cx.agents.wait(&handle).await?;
        fix_summary = rep.summary().to_string();
        attempts += 1;
        final_res = cx.exec.run("cargo test --attempt 2", None).await?;
    }

    let state = format!(
        "status={} output={} fix={}",
        final_res.status, final_res.output, fix_summary
    );
    let resp = cx
        .judge
        .noul(
            JsonValue::String(state),
            "Is the branch ready to merge?",
            None,
        )
        .await?;
    let passed = final_res.success() && resp.all_yes();

    let mut root = BTreeMap::new();
    root.insert("attempts".to_string(), JsonValue::Int(attempts));
    root.insert("fix_summary".to_string(), JsonValue::String(fix_summary));
    root.insert("judge_ready".to_string(), JsonValue::Bool(resp.all_yes()));
    root.insert("passed".to_string(), JsonValue::Bool(final_res.success()));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("ci_retry_report.json", &js).await?;
    println!("attempts={attempts} passed={passed}");
    Ok(())
}
