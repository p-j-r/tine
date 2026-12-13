use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("prs/*.json").await?;
    let mut routes: Vec<(String, String)> = Vec::new();
    let mut pending: Vec<usize> = Vec::new();
    let mut handles = Vec::new();

    for (idx, path) in files.iter().enumerate() {
        let doc = tine_std::json::parse(&cx.repo.read_to_string(path).await?)?;
        let pr = doc["pr"].as_str().unwrap_or("unknown").to_string();
        let changed = doc["files"].as_array().cloned().unwrap_or_default();
        let has_sql = changed.iter().any(|v| v.as_str().unwrap_or("").ends_with(".sql"));
        if has_sql {
            routes.push((pr, "database".to_string()));
        } else {
            let grant = cx.repo.file(path).await?.read_only();
            let task = Task::new(format!("Route reviewer for {pr}"))
                .budget_microusd(200_000)
                .grant(grant);
            handles.push(cx.agents.spawn(task).await?);
            pending.push(idx);
            routes.push((pr, String::new()));
        }
    }

    let reports = join_all(handles).await;
    for (k, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let rev = rep.data()["reviewer"].as_str().unwrap_or("core").to_string();
            routes[pending[k]].1 = rev;
        }
    }

    let mut db_count = 0usize;
    let mut items = Vec::new();
    for (pr, rev) in &routes {
        if rev == "database" {
            db_count += 1;
        }
        let mut obj = BTreeMap::new();
        obj.insert("pr".to_string(), JsonValue::String(pr.clone()));
        obj.insert("reviewer".to_string(), JsonValue::String(rev.clone()));
        items.push(JsonValue::Object(obj));
    }
    let mut root = BTreeMap::new();
    root.insert("routing".to_string(), JsonValue::Array(items));
    let mut s = tine_std::json::to_string(&JsonValue::Object(root));
    s.push('\n');
    cx.work.write("pr_routing.json", &s).await?;
    println!("prs={} database={}", routes.len(), db_count);
    Ok(())
}
