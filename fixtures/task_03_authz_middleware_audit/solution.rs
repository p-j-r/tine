use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let routes: Vec<String> = cx.repo.glob("routes/**/*.rs").await?;
    let mut handles = Vec::new();
    for r in &routes {
        let grant = cx.repo.file(r).await?.read_only();
        let task = Task::new(format!("Audit RBAC authz in {r}"))
            .budget_microusd(400_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut flagged = 0usize;
    let mut critical = 0usize;
    let mut md = String::from("# Authz Middleware Audit\n\n| Route | Severity | Summary |\n|---|---|---|\n");
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let sev = rep.data()["severity"].as_str().unwrap_or("none");
            if rep.found() {
                flagged += 1;
                if sev == "critical" {
                    critical += 1;
                }
            }
            md.push_str(&format!("| {} | {} | {} |\n", routes[idx], sev, rep.summary()));
        }
    }
    cx.work.write("authz_report.md", &md).await?;
    println!("routes={} flagged={} critical={}", routes.len(), flagged, critical);
    Ok(())
}
