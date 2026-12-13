use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let specs: Vec<String> = cx.repo.glob("specs/*.json").await?;
    let mut meta_list: Vec<(String, String, String)> = Vec::new();
    let mut handles = Vec::new();
    for path in &specs {
        let raw = cx.repo.read_to_string(path).await?;
        let doc = tine_std::json::parse(&raw)?;
        let service = doc["service"].as_str().unwrap_or("unknown").to_string();
        let version = doc["version"].as_str().unwrap_or("0.0.0").to_string();
        let grant = cx.repo.file(path).await?.read_only();
        let task = Task::new(format!("Check API compatibility for {service} {version} ({path})"))
            .budget_microusd(400_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
        meta_list.push((path.clone(), service, version));
    }
    let reports = join_all(handles).await;
    let mut compatible = 0usize;
    let mut breaking = 0usize;
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        let (_, service, version) = &meta_list[idx];
        if let Ok(rep) = res {
            if rep.found() {
                breaking += 1;
                lines.push(format!("BREAKING {service} {version}: {}", rep.summary()));
            } else {
                compatible += 1;
                lines.push(format!("COMPATIBLE {service} {version}: {}", rep.summary()));
            }
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("breaking_changes.txt", &body).await?;
    println!("compatible={compatible} breaking={breaking}");
    Ok(())
}
