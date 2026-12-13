use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let expected_rows = tine_std::csv::parse_with_headers(
        &cx.repo.read_to_string("expected_checksums.csv").await?,
    )?;
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    for r in &expected_rows {
        let p = r.get("path").cloned().unwrap_or_default();
        let h = r.get("sha256").cloned().unwrap_or_default();
        expected.insert(p, h);
    }

    let artifacts: Vec<String> = cx.repo.glob("artifacts/**/*").await?;
    let mut verified = 0usize;
    let mut mismatched = 0usize;
    let mut records = Vec::new();

    for p in &artifacts {
        let content = cx.repo.read_to_string(p).await?;
        let sha = tine_std::hash::sha256_str(&content);
        let b3 = tine_std::hash::blake3_str(&content);
        let fname = tine_std::path::file_name(p).unwrap_or("").to_string();
        let ext = tine_std::path::extension(p).unwrap_or("").to_string();
        let ok = expected.get(p).map(|e| e == &sha).unwrap_or(false);
        if ok {
            verified += 1;
        } else {
            mismatched += 1;
        }
        let mut obj = BTreeMap::new();
        obj.insert("blake3".to_string(), JsonValue::String(b3));
        obj.insert("ext".to_string(), JsonValue::String(ext));
        obj.insert("file_name".to_string(), JsonValue::String(fname));
        obj.insert("matched".to_string(), JsonValue::Bool(ok));
        obj.insert("path".to_string(), JsonValue::String(p.clone()));
        obj.insert("sha256".to_string(), JsonValue::String(sha));
        records.push(JsonValue::Object(obj));
    }

    let mut root = BTreeMap::new();
    root.insert("mismatched".to_string(), JsonValue::Int(mismatched as i64));
    root.insert("records".to_string(), JsonValue::Array(records));
    root.insert("verified".to_string(), JsonValue::Int(verified as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("manifest_verified.json", &js).await?;
    println!("verified={verified} mismatched={mismatched}");
    Ok(())
}
