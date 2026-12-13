use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("crashes/*.txt").await?;
    let re_exc = Regex::new(r"^Exception:\s+(\S+)")?;
    let re_frame = Regex::new(r"^\s+at\s+([A-Za-z0-9_]+)")?;
    let mut counts: HashMap<String, i64> = HashMap::new();

    for path in &files {
        let content = cx.repo.read_to_string(path).await?;
        let mut exc = String::from("Unknown");
        let mut frame = String::from("unknown");
        for line in content.lines() {
            if let Some(c) = re_exc.captures(line) {
                if let Some(m) = c.as_str(1) {
                    exc = m.to_string();
                }
            } else if frame == "unknown" {
                if let Some(c) = re_frame.captures(line) {
                    if let Some(m) = c.as_str(1) {
                        frame = m.to_string();
                    }
                }
            }
        }
        let sig = format!("{exc}@{frame}");
        let cur = counts.get(&sig).copied().unwrap_or(0);
        counts.insert(sig, cur + 1);
    }

    let mut sigs: Vec<String> = counts.keys().cloned().collect();
    sigs.sort();
    let mut handles = Vec::new();
    for sig in &sigs {
        let cnt = counts.get(sig).copied().unwrap_or(0);
        let task = Task::new(format!("Triage crash signature {sig} (count={cnt})"))
            .budget_microusd(250_000);
        handles.push(cx.agents.spawn(task).await?);
    }

    let reports = join_all(handles).await;
    let mut buckets = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let sig = &sigs[idx];
            let mut obj = BTreeMap::new();
            obj.insert("count".to_string(), JsonValue::Int(counts.get(sig).copied().unwrap_or(0)));
            obj.insert("owner".to_string(), rep.data()["owner"].clone());
            obj.insert("signature".to_string(), JsonValue::String(sig.clone()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            buckets.push(JsonValue::Object(obj));
        }
    }

    let mut root = BTreeMap::new();
    root.insert("buckets".to_string(), JsonValue::Array(buckets));
    let mut out = tine_std::json::to_string(&JsonValue::Object(root));
    out.push('\n');
    cx.work.write("crash_buckets.json", &out).await?;
    println!("crashes={} unique_buckets={}", files.len(), sigs.len());
    Ok(())
}
