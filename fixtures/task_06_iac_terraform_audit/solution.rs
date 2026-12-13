use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tf_files: Vec<String> = cx.repo.glob("infra/*.tf").await?;
    let mut handles = Vec::new();
    for f in &tf_files {
        let grant = cx.repo.file(f).await?.read_only();
        let task = Task::new(format!("Audit Terraform policy in {f}"))
            .budget_microusd(300_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    let mut violations = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                let mut v = BTreeMap::new();
                v.insert("file".to_string(), JsonValue::String(tf_files[idx].clone()));
                v.insert("rule".to_string(), rep.data()["rule"].clone());
                v.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
                violations.push(JsonValue::Object(v));
            }
        }
    }
    let count = violations.len();
    let mut root = BTreeMap::new();
    root.insert("scanned".to_string(), JsonValue::Int(tf_files.len() as i64));
    root.insert("violations".to_string(), JsonValue::Array(violations));
    let mut s = tine_std::json::to_string(&JsonValue::Object(root));
    s.push('\n');
    cx.work.write("iac_findings.json", &s).await?;
    println!("tf_files={} violations={}", tf_files.len(), count);
    Ok(())
}
