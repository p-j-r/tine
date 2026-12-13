use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("sales/*.csv").await?;
    let mut totals: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    let mut anomalies = 0i64;
    let mut grand_cents = 0i64;

    for f in &files {
        let raw = cx.repo.read_to_string(f).await?;
        let rows = tine_std::csv::parse_with_headers(&raw)?;
        for row in &rows {
            let sku = row.get("sku").cloned().unwrap_or_default();
            let qty: i64 = row.get("qty").and_then(|s| s.parse().ok()).unwrap_or(0);
            let unit: i64 = row.get("unit_cents").and_then(|s| s.parse().ok()).unwrap_or(0);
            if qty < 0 {
                anomalies += 1;
            }
            let delta = qty * unit;
            grand_cents += delta;
            let cur = totals.get(&sku).copied().unwrap_or((0, 0));
            totals.insert(sku, (cur.0 + qty, cur.1 + delta));
        }
    }

    let mut out_rows = vec![vec![
        "sku".to_string(),
        "total_qty".to_string(),
        "total_cents".to_string(),
    ]];
    for (sku, (q, c)) in &totals {
        out_rows.push(vec![sku.clone(), q.to_string(), c.to_string()]);
    }
    cx.work.write("reconciled.csv", &tine_std::csv::to_csv(&out_rows)?).await?;

    let mut summary = BTreeMap::new();
    summary.insert("anomalies".to_string(), JsonValue::Int(anomalies));
    summary.insert("skus".to_string(), JsonValue::Int(totals.len() as i64));
    summary.insert("total_cents".to_string(), JsonValue::Int(grand_cents));
    let mut js = tine_std::json::to_string(&JsonValue::Object(summary));
    js.push('\n');
    cx.work.write("reconcile_summary.json", &js).await?;
    println!("skus={} anomalies={} total_cents={}", totals.len(), anomalies, grand_cents);
    Ok(())
}
