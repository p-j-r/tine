use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let alerts_doc = tine_std::json::parse(&cx.repo.read_to_string("alerts/dependabot.json").await?)?;
    let sbom_doc = tine_std::json::parse(&cx.repo.read_to_string("repo_sbom.json").await?)?;
    let alerts = alerts_doc["alerts"].as_array().cloned().unwrap_or_default();

    let mut actionable_meta: Vec<(String, String, String)> = Vec::new();
    let mut ignored = 0usize;
    let mut handles = Vec::new();

    for a in &alerts {
        let cve = a["cve"].as_str().unwrap_or("").to_string();
        let pkg = a["package"].as_str().unwrap_or("").to_string();
        let sev = a["severity"].as_str().unwrap_or("low").to_string();
        let scope = sbom_doc["packages"][pkg.as_str()].as_str().unwrap_or("dev");
        if scope == "runtime" && (sev == "critical" || sev == "high") {
            let task = Task::new(format!("Plan upgrade for {cve} affecting runtime package {pkg} ({sev})"))
                .budget_microusd(250_000);
            handles.push(cx.agents.spawn(task).await?);
            actionable_meta.push((cve, pkg, sev));
        } else {
            ignored += 1;
        }
    }

    let reports = join_all(handles).await;
    let mut actions = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let (cve, pkg, sev) = &actionable_meta[idx];
            let mut obj = BTreeMap::new();
            obj.insert("cve".to_string(), JsonValue::String(cve.clone()));
            obj.insert("fix_version".to_string(), rep.data()["fix_version"].clone());
            obj.insert("package".to_string(), JsonValue::String(pkg.clone()));
            obj.insert("severity".to_string(), JsonValue::String(sev.clone()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            actions.push(JsonValue::Object(obj));
        }
    }

    let mut root = BTreeMap::new();
    root.insert("actions".to_string(), JsonValue::Array(actions));
    root.insert("ignored".to_string(), JsonValue::Int(ignored as i64));
    let mut out = tine_std::json::to_string(&JsonValue::Object(root));
    out.push('\n');
    cx.work.write("cve_triage.json", &out).await?;
    println!("actionable={} ignored={}", actionable_meta.len(), ignored);
    Ok(())
}
