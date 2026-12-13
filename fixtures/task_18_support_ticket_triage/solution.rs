use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("tickets/*.json").await?;
    let mut rows: Vec<(i64, String, String, String)> = Vec::new();
    let mut escalate_idx: Vec<usize> = Vec::new();
    let mut handles = Vec::new();

    for (idx, p) in files.iter().enumerate() {
        let doc = tine_std::json::parse(&cx.repo.read_to_string(p).await?)?;
        let tid = doc["ticket_id"].as_str().unwrap_or("TKT-0").to_string();
        let cat = doc["category"].as_str().unwrap_or("feature").to_string();
        let sla = match cat.as_str() {
            "outage" => 1i64,
            "auth" => 4,
            "billing" => 12,
            _ => 48,
        };
        if cat == "outage" {
            let grant = cx.repo.file(p).await?.read_only();
            let task = Task::new(format!("Escalate outage ticket {tid}"))
                .budget_microusd(200_000)
                .grant(grant);
            handles.push(cx.agents.spawn(task).await?);
            escalate_idx.push(idx);
        }
        rows.push((sla, tid, cat, String::from("standard-queue")));
    }

    let reports = join_all(handles).await;
    for (k, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            rows[escalate_idx[k]].3 = rep.summary().to_string();
        }
    }

    rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut csv_rows = vec![vec![
        "ticket_id".to_string(),
        "category".to_string(),
        "sla_hours".to_string(),
        "escalation_note".to_string(),
    ]];
    for (sla, tid, cat, note) in &rows {
        csv_rows.push(vec![tid.clone(), cat.clone(), sla.to_string(), note.clone()]);
    }
    cx.work.write("ticket_queue.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    println!("tickets={} escalated={}", rows.len(), escalate_idx.len());
    Ok(())
}
