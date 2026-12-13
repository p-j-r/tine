use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let migrations: Vec<String> = cx.repo.glob("migrations/*.sql").await?;
    let mut handles = Vec::new();
    for m in &migrations {
        let grant = cx.repo.file(m).await?.read_only();
        let task = Task::new(format!("Audit SQL migration safety for {m}"))
            .budget_microusd(250_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut unsafe_count = 0usize;
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                unsafe_count += 1;
                lines.push(format!("UNSAFE {}: {}", migrations[idx], rep.summary()));
            } else {
                lines.push(format!("SAFE {}: {}", migrations[idx], rep.summary()));
            }
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("migration_audit.txt", &body).await?;
    println!("unsafe_migrations={} of {}", unsafe_count, migrations.len());
    Ok(())
}
