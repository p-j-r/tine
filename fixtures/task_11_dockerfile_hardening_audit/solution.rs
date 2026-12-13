use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("containers/*/Dockerfile").await?;
    let mut handles = Vec::new();
    for f in &files {
        let grant = cx.repo.file(f).await?.read_only();
        let task = Task::new(format!("Audit Dockerfile hardening for {f}"))
            .budget_microusd(300_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut flagged = 0usize;
    let mut total_failed = 0i64;
    let mut items = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                flagged += 1;
            }
            let failed = rep.data()["checks_failed"].as_i64().unwrap_or(0);
            total_failed += failed;
            let mut obj = BTreeMap::new();
            obj.insert("checks_failed".to_string(), JsonValue::Int(failed));
            obj.insert("file".to_string(), JsonValue::String(files[idx].clone()));
            obj.insert("flagged".to_string(), JsonValue::Bool(rep.found()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            items.push(JsonValue::Object(obj));
        }
    }
    let mut root = BTreeMap::new();
    root.insert("containers".to_string(), JsonValue::Array(items));
    root.insert("total_failed_checks".to_string(), JsonValue::Int(total_failed));
    let mut out = tine_std::json::to_string(&JsonValue::Object(root));
    out.push('\n');
    cx.work.write("container_audit.json", &out).await?;
    println!("dockerfiles_flagged={} of {}", flagged, files.len());
    Ok(())
}
