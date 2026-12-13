use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let logs: Vec<String> = cx.repo.glob("access/*.log").await?;
    let re = Regex::new(r"^(GET|POST|PUT)\s+(\S+)\s+(\d{3})\s+(\d+)ms$")?;
    let mut by_path: BTreeMap<String, i64> = BTreeMap::new();
    let mut requests = 0i64;
    let mut errors_5xx = 0i64;
    let mut max_ms = 0i64;

    for f in &logs {
        let text = cx.repo.read_to_string(f).await?;
        for line in text.lines() {
            if let Some(caps) = re.captures(line) {
                let raw_p = caps.as_str(2).unwrap_or("/").trim_start_matches('/');
                let norm = tine_std::path::normalize(raw_p)?;
                let status: i64 = caps.as_str(3).and_then(|s| s.parse().ok()).unwrap_or(0);
                let ms: i64 = caps.as_str(4).and_then(|s| s.parse().ok()).unwrap_or(0);
                requests += 1;
                if status >= 500 {
                    errors_5xx += 1;
                }
                if ms > max_ms {
                    max_ms = ms;
                }
                let cur = by_path.get(&norm).copied().unwrap_or(0);
                by_path.insert(norm, cur + 1);
            }
        }
    }

    let mut paths_obj = BTreeMap::new();
    for (k, v) in &by_path {
        paths_obj.insert(k.clone(), JsonValue::Int(*v));
    }
    let mut root = BTreeMap::new();
    root.insert("by_path".to_string(), JsonValue::Object(paths_obj));
    root.insert("errors_5xx".to_string(), JsonValue::Int(errors_5xx));
    root.insert("max_ms".to_string(), JsonValue::Int(max_ms));
    root.insert("requests".to_string(), JsonValue::Int(requests));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("traffic_report.json", &js).await?;
    println!("requests={requests} errors_5xx={errors_5xx} max_ms={max_ms}");
    Ok(())
}
