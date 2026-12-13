use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("metrics/*.json").await?;
    let mut regressed: Vec<String> = Vec::new();
    let mut handles = Vec::new();

    for p in &files {
        let doc = tine_std::json::parse(&cx.repo.read_to_string(p).await?)?;
        let svc = doc["service"].as_str().unwrap_or("unknown").to_string();
        let b_p99 = doc["baseline_p99_ms"].as_i64().unwrap_or(0);
        let c_p99 = doc["canary_p99_ms"].as_i64().unwrap_or(0);
        let b_err = doc["baseline_err_bps"].as_i64().unwrap_or(0);
        let c_err = doc["canary_err_bps"].as_i64().unwrap_or(0);
        if c_p99 * 100 > b_p99 * 125 || c_err > b_err + 50 {
            let grant = cx.repo.file(p).await?.read_only();
            let task = Task::new(format!("Triage canary regression in {svc}"))
                .budget_microusd(250_000)
                .grant(grant);
            handles.push(cx.agents.spawn(task).await?);
            regressed.push(svc);
        }
    }

    let reports = join_all(handles).await;
    let mut details = Vec::new();
    for (i, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let mut obj = BTreeMap::new();
            obj.insert("cause".to_string(), rep.data()["cause"].clone());
            obj.insert("service".to_string(), JsonValue::String(regressed[i].clone()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            details.push(JsonValue::Object(obj));
        }
    }

    let decision = if regressed.is_empty() { "promote" } else { "rollback" };
    let mut root = BTreeMap::new();
    root.insert("decision".to_string(), JsonValue::String(decision.to_string()));
    root.insert("regressions".to_string(), JsonValue::Array(details));
    let mut out = tine_std::json::to_string(&JsonValue::Object(root));
    out.push('\n');
    cx.work.write("canary_decision.json", &out).await?;
    println!("decision={} regressions={}", decision, regressed.len());
    Ok(())
}
