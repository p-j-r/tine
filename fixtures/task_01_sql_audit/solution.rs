use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let modules: Vec<String> = cx.repo.glob("src/**/*.rs").await?;
    let mut handles = Vec::new();
    for m in &modules {
        let grant = cx.repo.file(m).await?.read_only();
        let task = Task::new(format!("Audit {m} for unsafe SQL"))
            .budget_microusd(500_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut flagged = 0usize;
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        let module = &modules[idx];
        match res {
            Ok(rep) => {
                if rep.found() {
                    flagged += 1;
                    lines.push(format!("FLAGGED {module}: {}", rep.summary()));
                } else {
                    lines.push(format!("CLEAN {module}: {}", rep.summary()));
                }
            }
            Err(err) => {
                lines.push(format!("ERROR {module}: {err}"));
            }
        }
    }
    lines.push(format!("{flagged} of {} modules flagged", modules.len()));
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("audit_summary.txt", &body).await?;
    println!("{flagged} of {} modules flagged", modules.len());
    Ok(())
}
