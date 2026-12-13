use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let logs: Vec<String> = cx.repo.glob("logs/*.log").await?;
    let re = Regex::new(r"^(PANIC|ERROR|WARN|INFO)\s+")?;
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut escalate_paths: Vec<String> = Vec::new();
    let mut handles = Vec::new();

    for path in &logs {
        let text = cx.repo.read_to_string(path).await?;
        let mut needs_triage = false;
        for line in text.lines() {
            if let Some(caps) = re.captures(line) {
                if let Some(sev) = caps.as_str(1) {
                    let cur = counts.get(sev).copied().unwrap_or(0);
                    counts.insert(sev.to_string(), cur + 1);
                    if sev == "PANIC" || sev == "ERROR" {
                        needs_triage = true;
                    }
                }
            }
        }
        if needs_triage {
            let cap = cx.repo.file(path).await?.read_only();
            let task = Task::new(format!("Triage incident log {path}"))
                .budget_microusd(300_000)
                .grant(cap);
            handles.push(cx.agents.spawn(task).await?);
            escalate_paths.push(path.clone());
        }
    }

    let reports = join_all(handles).await;
    let mut escalations = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let mut obj = BTreeMap::new();
            obj.insert("log".to_string(), JsonValue::String(escalate_paths[idx].clone()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            obj.insert("team".to_string(), rep.data()["team"].clone());
            escalations.push(JsonValue::Object(obj));
        }
    }

    let panic_n = counts.get("PANIC").copied().unwrap_or(0);
    let error_n = counts.get("ERROR").copied().unwrap_or(0);
    let mut counts_obj = BTreeMap::new();
    for (k, v) in &counts {
        counts_obj.insert(k.clone(), JsonValue::Int(*v));
    }
    let mut root = BTreeMap::new();
    root.insert("counts".to_string(), JsonValue::Object(counts_obj));
    root.insert("escalations".to_string(), JsonValue::Array(escalations));
    let mut json_str = tine_std::json::to_string(&JsonValue::Object(root));
    json_str.push('\n');
    cx.work.write("triage_summary.json", &json_str).await?;
    println!("panic={} error={} escalated={}", panic_n, error_n, escalate_paths.len());
    Ok(())
}
