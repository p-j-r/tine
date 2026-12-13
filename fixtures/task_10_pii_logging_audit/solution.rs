use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let workers: Vec<String> = cx.repo.glob("workers/*.rs").await?;
    let mut handles = Vec::new();
    for w in &workers {
        let grant = cx.repo.file(w).await?.read_only();
        let task = Task::new(format!("Audit {w} for PII or token logging"))
            .budget_microusd(300_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut leaks = 0usize;
    let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                leaks += 1;
                let kind = rep.data()["kind"].as_str().unwrap_or("unknown").to_string();
                let cur = by_kind.get(&kind).copied().unwrap_or(0);
                by_kind.insert(kind.clone(), cur + 1);
                lines.push(format!("LEAK {} [{}]: {}", workers[idx], kind, rep.summary()));
            }
        }
    }
    for (k, v) in &by_kind {
        lines.push(format!("COUNT {k}={v}"));
    }
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("pii_findings.txt", &body).await?;
    println!("workers={} leaks={}", workers.len(), leaks);
    Ok(())
}
