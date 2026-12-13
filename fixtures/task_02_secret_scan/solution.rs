use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut files: Vec<String> = Vec::new();
    for p in cx.repo.glob("config/**/*").await? {
        if !files.contains(&p) {
            files.push(p);
        }
    }
    for p in cx.repo.glob("src/**/*").await? {
        if !files.contains(&p) {
            files.push(p);
        }
    }
    files.sort();

    let mut handles = Vec::new();
    for f in &files {
        let cap = cx.repo.file(f).await?.read_only();
        let task = Task::new(format!("Scan {f} for hardcoded secrets"))
            .budget_microusd(300_000)
            .grant(cap);
        handles.push(cx.agents.spawn(task).await?);
    }

    let reports = join_all(handles).await;
    let mut findings = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            if rep.found() {
                let mut item = BTreeMap::new();
                item.insert("file".to_string(), JsonValue::String(files[idx].clone()));
                item.insert("severity".to_string(), rep.data()["severity"].clone());
                item.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
                findings.push(JsonValue::Object(item));
            }
        }
    }

    let flagged = findings.len();
    let total = files.len();
    let mut out = BTreeMap::new();
    out.insert("findings".to_string(), JsonValue::Array(findings));
    out.insert("flagged_count".to_string(), JsonValue::Int(flagged as i64));
    out.insert("total_scanned".to_string(), JsonValue::Int(total as i64));
    let mut body = tine_std::json::to_string_pretty(&JsonValue::Object(out));
    body.push('\n');
    cx.work.write("findings.json", &body).await?;
    println!("flagged={flagged} total={total}");
    Ok(())
}
