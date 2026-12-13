use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("manifests/**/*.json").await?;
    let mut csv_rows: Vec<Vec<String>> = vec![vec![
        "package".to_string(),
        "version".to_string(),
        "stem".to_string(),
        "dep_count".to_string(),
    ]];
    let mut dep_counts: BTreeMap<String, i64> = BTreeMap::new();

    for raw_path in &files {
        let norm = tine_std::path::normalize(raw_path)?;
        let stem = tine_std::path::file_stem(&norm).unwrap_or("unknown").to_string();
        let doc = tine_std::json::parse(&cx.repo.read_to_string(&norm).await?)?;
        let pkg = doc["package"].as_str().unwrap_or("unknown").to_string();
        let ver = doc["version"].as_str().unwrap_or("0.0.0").to_string();
        let deps = doc["deps"].as_array().cloned().unwrap_or_default();
        for d in &deps {
            if let Some(dn) = d.as_str() {
                let cur = dep_counts.get(dn).copied().unwrap_or(0);
                dep_counts.insert(dn.to_string(), cur + 1);
            }
        }
        csv_rows.push(vec![pkg, ver, stem, deps.len().to_string()]);
    }

    let mut dep_obj = BTreeMap::new();
    for (k, v) in &dep_counts {
        dep_obj.insert(k.clone(), JsonValue::Int(*v));
    }
    let mut root = BTreeMap::new();
    root.insert("dependency_usage".to_string(), JsonValue::Object(dep_obj));
    root.insert("packages".to_string(), JsonValue::Int(files.len() as i64));

    cx.work.write("sbom_summary.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    let mut json_s = tine_std::json::to_string(&JsonValue::Object(root));
    json_s.push('\n');
    cx.work.write("sbom_rollup.json", &json_s).await?;
    println!("packages={} unique_deps={}", files.len(), dep_counts.len());
    Ok(())
}
