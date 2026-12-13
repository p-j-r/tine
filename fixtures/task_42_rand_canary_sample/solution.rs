use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let sub = cx.repo.subdir("shards").await?.read_only();
    let entries = sub.read_dir(".").await?;
    let mut shards: Vec<String> = Vec::new();
    for e in &entries {
        if e.is_file {
            shards.push(e.name.clone());
        }
    }
    cx.rand.shuffle(&mut shards).await?;
    let port = cx.rand.range(8000, 9000).await?;
    let ts = cx.clock.now().await?;

    let mut selected = Vec::new();
    let mut handles = Vec::new();
    for s in shards.iter().take(2) {
        let cap = sub.file(s).await?.read_only();
        let task = Task::new(format!("Probe canary {s} on port {port}"))
            .budget_microusd(200_000)
            .grant(cap);
        handles.push(cx.agents.spawn(task).await?);
        selected.push(s.clone());
    }

    let reports = join_all(handles).await;
    let mut probes = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let mut o = BTreeMap::new();
            o.insert("shard".to_string(), JsonValue::String(selected[idx].clone()));
            o.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            probes.push(JsonValue::Object(o));
        }
    }

    let mut root = BTreeMap::new();
    root.insert("port".to_string(), JsonValue::Int(port as i64));
    root.insert("probes".to_string(), JsonValue::Array(probes));
    root.insert("selected".to_string(), JsonValue::Array(selected.iter().cloned().map(JsonValue::String).collect()));
    root.insert("timestamp_ms".to_string(), JsonValue::Int(ts as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("canary_plan.json", &js).await?;
    println!("port={} selected={},{}", port, selected[0], selected[1]);
    Ok(())
}
