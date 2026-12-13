use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let logs: Vec<String> = cx.repo.glob("ci_runs/*.log").await?;
    let re_compile = Regex::new(r"error\[E\d+\]")?;
    let re_timeout = Regex::new(r"(timed out|exceeded deadline)")?;
    let re_assert = Regex::new(r"assertion .* failed")?;

    let mut categories: Vec<String> = Vec::new();
    let mut spawn_indices: Vec<usize> = Vec::new();
    let mut handles = Vec::new();

    for (idx, path) in logs.iter().enumerate() {
        let body = cx.repo.read_to_string(path).await?;
        let cat = if re_compile.is_match(&body) {
            "compile_error"
        } else if re_timeout.is_match(&body) {
            "timeout"
        } else if re_assert.is_match(&body) {
            "assertion_failure"
        } else {
            "flaky_infra"
        };
        categories.push(cat.to_string());
        if cat == "assertion_failure" || cat == "flaky_infra" {
            let grant = cx.repo.file(path).await?.read_only();
            let task = Task::new(format!("Diagnose {cat} in {path}"))
                .budget_microusd(250_000)
                .grant(grant);
            handles.push(cx.agents.spawn(task).await?);
            spawn_indices.push(idx);
        }
    }

    let reports = join_all(handles).await;
    let mut notes: Vec<String> = vec![String::from("static classification"); logs.len()];
    for (k, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            notes[spawn_indices[k]] = rep.summary().to_string();
        }
    }

    let mut lines = Vec::new();
    for i in 0..logs.len() {
        lines.push(format!("{} [{}]: {}", logs[i], categories[i], notes[i]));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    cx.work.write("ci_triage.txt", &out).await?;
    println!("runs={} agents_invoked={}", logs.len(), spawn_indices.len());
    Ok(())
}
