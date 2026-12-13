use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut attempts = 1i64;
    let first = cx.exec.run("cargo test --attempt 1", 30).await?;
    let mut final_res = first;
    let mut fix_summary = String::from("none");

    if !final_res.success() {
        let cap = cx.repo.file("src/parser.rs").await?.read_only();
        let task = Task::new(format!("Fix failing test in src/parser.rs: {}", final_res.stderr))
            .budget_microusd(500_000)
            .grant(cap);
        let handle = cx.agents.spawn(task).await?;
        let rep = cx.agents.wait(&handle).await?;
        fix_summary = rep.summary().to_string();
        attempts += 1;
        final_res = cx.exec.run("cargo test --attempt 2", 30).await?;
    }

    let state = format!("exit_code={} stdout={} fix={}", final_res.exit_code, final_res.stdout, fix_summary);
    let verdicts = cx.judge.ask(&state, vec!["Is the branch ready to merge?".to_string()]).await?;
    let passed = final_res.success() && verdicts.all_yes();

    let mut root = BTreeMap::new();
    root.insert("attempts".to_string(), JsonValue::Int(attempts));
    root.insert("fix_summary".to_string(), JsonValue::String(fix_summary));
    root.insert("judge_ready".to_string(), JsonValue::Bool(verdicts.all_yes()));
    root.insert("passed".to_string(), JsonValue::Bool(final_res.success()));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("ci_retry_report.json", &js).await?;
    println!("attempts={attempts} passed={passed}");
    Ok(())
}
