use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let manifests: Vec<String> = cx.repo.glob("deploy/*.yaml").await?;
    let mut handles = Vec::new();
    for m in &manifests {
        let grant = cx.repo.file(m).await?.read_only();
        let task = Task::new(format!("Audit k8s manifest {m}"))
            .budget_microusd(350_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut flagged = 0usize;
    let mut total_issues = 0usize;
    let mut entries = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                flagged += 1;
            }
            let issues = rep.data()["issues"].as_array().cloned().unwrap_or_default();
            total_issues += issues.len();
            let mut obj = BTreeMap::new();
            obj.insert("found".to_string(), JsonValue::Bool(rep.found()));
            obj.insert("issues".to_string(), JsonValue::Array(issues));
            obj.insert("manifest".to_string(), JsonValue::String(manifests[idx].clone()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            entries.push(JsonValue::Object(obj));
        }
    }
    let mut root = BTreeMap::new();
    root.insert("entries".to_string(), JsonValue::Array(entries));
    root.insert("flagged".to_string(), JsonValue::Int(flagged as i64));
    root.insert("total_issues".to_string(), JsonValue::Int(total_issues as i64));
    let mut out = tine_std::json::to_string(&JsonValue::Object(root));
    out.push('\n');
    cx.work.write("k8s_audit.json", &out).await?;
    println!("manifests={} flagged={} total_issues={}", manifests.len(), flagged, total_issues);
    Ok(())
}
