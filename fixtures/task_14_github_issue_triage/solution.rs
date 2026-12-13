use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("issues/*.json").await?;
    let mut pending_indices: Vec<usize> = Vec::new();
    let mut handles = Vec::new();
    let mut rows: Vec<(String, String, String)> = Vec::new();

    for (idx, path) in files.iter().enumerate() {
        let raw = cx.repo.read_to_string(path).await?;
        let val = tine_std::json::parse(&raw)?;
        let id = val["id"].as_str().unwrap_or("unknown").to_string();
        let labels = val["labels"].as_array().cloned().unwrap_or_default();
        if labels.is_empty() {
            let title = val["title"].as_str().unwrap_or("");
            let grant = cx.repo.file(path).await?.read_only();
            let task = Task::new(format!("Classify unlabeled issue {id}: {title}"))
                .budget_microusd(200_000)
                .grant(grant);
            handles.push(cx.agents.spawn(task).await?);
            pending_indices.push(idx);
            rows.push((id, String::new(), String::new()));
        } else {
            let comp = val["component"].as_str().unwrap_or("general").to_string();
            let prio = val["priority"].as_str().unwrap_or("p2").to_string();
            rows.push((id, comp, prio));
        }
    }

    let reports = join_all(handles).await;
    for (k, res) in reports.iter().enumerate() {
        let row_idx = pending_indices[k];
        if let Ok(rep) = res {
            let comp = rep.data()["component"].as_str().unwrap_or("general").to_string();
            let prio = rep.data()["priority"].as_str().unwrap_or("p2").to_string();
            rows[row_idx].1 = comp;
            rows[row_idx].2 = prio;
        }
    }

    let mut p0 = 0usize;
    let mut csv_rows: Vec<Vec<String>> = vec![vec![
        "id".to_string(),
        "component".to_string(),
        "priority".to_string(),
    ]];
    for (id, comp, prio) in &rows {
        if prio == "p0" {
            p0 += 1;
        }
        csv_rows.push(vec![id.clone(), comp.clone(), prio.clone()]);
    }
    let csv_text = tine_std::csv::to_csv(&csv_rows)?;
    cx.work.write("triaged_issues.csv", &csv_text).await?;
    println!("triaged={} p0={}", rows.len(), p0);
    Ok(())
}
