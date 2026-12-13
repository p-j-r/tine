use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let paths: Vec<String> = cx.repo.glob("packages/*/manifest.json").await?;
    let mut pkgs: Vec<(String, String)> = Vec::new();
    let mut handles = Vec::new();
    for p in &paths {
        let raw = cx.repo.read_to_string(p).await?;
        let val = tine_std::json::parse(&raw)?;
        let name = val["name"].as_str().unwrap_or("unknown").to_string();
        let license = val["license"].as_str().unwrap_or("UNKNOWN").to_string();
        let grant = cx.repo.file(p).await?.read_only();
        let task = Task::new(format!("Audit license {license} for package {name}"))
            .budget_microusd(200_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
        pkgs.push((name, license));
    }
    let reports = join_all(handles).await;
    let mut rows: Vec<Vec<String>> = vec![vec![
        "package".to_string(),
        "license".to_string(),
        "compliant".to_string(),
        "summary".to_string(),
    ]];
    let mut noncompliant = 0usize;
    for (idx, res) in reports.iter().enumerate() {
        let (name, license) = &pkgs[idx];
        if let Ok(rep) = res {
            let compliant = !rep.found();
            if !compliant {
                noncompliant += 1;
            }
            rows.push(vec![
                name.clone(),
                license.clone(),
                compliant.to_string(),
                rep.summary().to_string(),
            ]);
        }
    }
    let csv_out = tine_std::csv::to_csv(&rows)?;
    cx.work.write("license_audit.csv", &csv_out).await?;
    println!("noncompliant={} of {}", noncompliant, pkgs.len());
    Ok(())
}
