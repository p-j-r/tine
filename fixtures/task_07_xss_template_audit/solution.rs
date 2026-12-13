use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let templates: Vec<String> = cx.repo.glob("templates/*.html").await?;
    let mut handles = Vec::new();
    for t in &templates {
        let grant = cx.repo.file(t).await?.read_only();
        let task = Task::new(format!("Audit HTML template {t} for XSS"))
            .budget_microusd(250_000)
            .profile("security")
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut risks = 0usize;
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                risks += 1;
                lines.push(format!("RISK {}: {}", templates[idx], rep.summary()));
            } else {
                lines.push(format!("SAFE {}: {}", templates[idx], rep.summary()));
            }
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("xss_report.txt", &body).await?;
    println!("templates={} xss_risks={}", templates.len(), risks);
    Ok(())
}
