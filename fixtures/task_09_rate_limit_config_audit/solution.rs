use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let configs: Vec<String> = cx.repo.glob("services/*.toml").await?;
    let mut handles = Vec::new();
    for c in &configs {
        let grant = cx.repo.file(c).await?.read_only();
        let task = Task::new(format!("Audit rate limits in {c}"))
            .budget_microusd(250_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut flagged = 0usize;
    let mut results = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                flagged += 1;
            }
            let mut m = BTreeMap::new();
            m.insert("flagged".to_string(), JsonValue::Bool(rep.found()));
            m.insert("rpm".to_string(), rep.data()["rpm"].clone());
            m.insert("service".to_string(), JsonValue::String(configs[idx].clone()));
            m.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            results.push(JsonValue::Object(m));
        }
    }
    let mut root = BTreeMap::new();
    root.insert("flagged".to_string(), JsonValue::Int(flagged as i64));
    root.insert("services".to_string(), JsonValue::Array(results));
    let mut s = tine_std::json::to_string(&JsonValue::Object(root));
    s.push('\n');
    cx.work.write("gateway_audit.json", &s).await?;
    println!("services_flagged={}/{}", flagged, configs.len());
    Ok(())
}
