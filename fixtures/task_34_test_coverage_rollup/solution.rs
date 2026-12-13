use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let rows = tine_std::csv::parse_with_headers(&cx.repo.read_to_string("coverage/report.csv").await?)?;
    let meta = tine_std::json::parse(&cx.repo.read_to_string("modules/meta.json").await?)?;
    let min_pct = meta["min_pct"].as_i64().unwrap_or(80);
    let mut dirs: BTreeMap<String, (i64, i64, usize)> = BTreeMap::new();

    for r in &rows {
        let f = r.get("file").cloned().unwrap_or_default();
        if !tine_std::path::glob_match("src/**/*.rs", &f)? {
            continue;
        }
        let _stem = tine_std::path::file_stem(&f).unwrap_or("");
        let dir = tine_std::path::parent(&f).unwrap_or(".").to_string();
        let cov: i64 = r.get("covered").and_then(|s| s.parse().ok()).unwrap_or(0);
        let tot: i64 = r.get("total").and_then(|s| s.parse().ok()).unwrap_or(0);
        let cur = dirs.get(&dir).copied().unwrap_or((0, 0, 0));
        dirs.insert(dir, (cur.0 + cov, cur.1 + tot, cur.2 + 1));
    }

    let mut csv_rows = vec![vec![
        "dir".to_string(),
        "covered".to_string(),
        "total".to_string(),
        "pct".to_string(),
    ]];
    let mut low = Vec::new();
    for (dir, (cov, tot, _cnt)) in &dirs {
        let pct = if *tot > 0 { (*cov * 100) / *tot } else { 0 };
        csv_rows.push(vec![dir.clone(), cov.to_string(), tot.to_string(), pct.to_string()]);
        if pct < min_pct {
            low.push(JsonValue::String(dir.clone()));
        }
    }

    cx.work.write("coverage_summary.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    let low_len = low.len();
    let mut root = BTreeMap::new();
    root.insert("below_threshold".to_string(), JsonValue::Array(low));
    root.insert("threshold".to_string(), JsonValue::Int(min_pct));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("low_coverage.json", &js).await?;
    println!("dirs={} below_80={}", dirs.len(), low_len);
    Ok(())
}
