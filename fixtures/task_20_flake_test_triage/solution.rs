use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let runs: Vec<String> = cx.repo.glob("test_history/*.json").await?;
    let mut stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for path in &runs {
        let doc = tine_std::json::parse(&cx.repo.read_to_string(path).await?)?;
        if let Some(obj) = doc["results"].as_object() {
            for (name, val) in obj {
                let passed = val.as_bool().unwrap_or(false);
                let cur = stats.get(name).copied().unwrap_or((0, 0));
                if passed {
                    stats.insert(name.clone(), (cur.0 + 1, cur.1));
                } else {
                    stats.insert(name.clone(), (cur.0, cur.1 + 1));
                }
            }
        }
    }

    let mut flaky_names: Vec<String> = Vec::new();
    let mut solid_fail = 0usize;
    let mut handles = Vec::new();
    for (name, (p, f)) in &stats {
        if *p > 0 && *f > 0 {
            let task = Task::new(format!("Diagnose flaky test {name} (pass={p}, fail={f})"))
                .budget_microusd(200_000);
            handles.push(cx.agents.spawn(task).await?);
            flaky_names.push(name.clone());
        } else if *p == 0 && *f > 0 {
            solid_fail += 1;
        }
    }

    let reports = join_all(handles).await;
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        let name = &flaky_names[idx];
        let (p, f) = stats.get(name).copied().unwrap_or((0, 0));
        if let Ok(rep) = res {
            lines.push(format!("FLAKY {name} (pass={p} fail={f}): {}", rep.summary()));
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("flaky_tests.txt", &body).await?;
    println!("tests={} flaky={} solid_fail={}", stats.len(), flaky_names.len(), solid_fail);
    Ok(())
}
