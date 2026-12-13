use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let raw = cx.repo.read_to_string("lint/clippy_output.txt").await?;
    let rules = tine_std::json::parse(&cx.repo.read_to_string("lint/rules.json").await?)?;
    let re = Regex::new(r"^(warning|error)\[(W\d+|E\d+)\]:\s+([^\s:]+)")?;

    let mut rows: Vec<(String, String, String, String)> = Vec::new();
    let mut corr_indices: Vec<usize> = Vec::new();
    let mut handles = Vec::new();

    for line in raw.lines() {
        if let Some(caps) = re.captures(line) {
            let code = caps.as_str(2).unwrap_or("").to_string();
            let file = caps.as_str(3).unwrap_or("").to_string();
            let bucket = rules[code.as_str()].as_str().unwrap_or("style").to_string();
            let idx = rows.len();
            if bucket == "correctness" {
                let task = Task::new(format!("Triage correctness lint {code} in {file}"))
                    .budget_microusd(200_000);
                handles.push(cx.agents.spawn(task).await?);
                corr_indices.push(idx);
            }
            rows.push((code, file, bucket, String::from("queued")));
        }
    }

    let reports = join_all(handles).await;
    for (k, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            rows[corr_indices[k]].3 = rep.summary().to_string();
        }
    }

    let mut csv_rows = vec![vec![
        "code".to_string(),
        "file".to_string(),
        "bucket".to_string(),
        "note".to_string(),
    ]];
    for (c, f, b, n) in &rows {
        csv_rows.push(vec![c.clone(), f.clone(), b.clone(), n.clone()]);
    }
    cx.work.write("lint_triage.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    println!("warnings={} correctness={}", rows.len(), corr_indices.len());
    Ok(())
}
