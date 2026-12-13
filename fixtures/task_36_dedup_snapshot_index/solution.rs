use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("snapshots/**/*.json").await?;
    let mut seen: HashSet<String> = HashSet::new();
    let mut groups: HashMap<String, (String, Vec<String>)> = HashMap::new();

    for p in &files {
        let canon = tine_std::json::to_string(&tine_std::json::parse(&cx.repo.read_to_string(p).await?)?);
        let b3 = tine_std::hash::blake3_str(&canon);
        let sha = tine_std::hash::sha256_str(&canon);
        if seen.insert(b3.clone()) {
            groups.insert(b3, (sha, vec![p.clone()]));
        } else if let Some(entry) = groups.get_mut(&b3) {
            entry.1.push(p.clone());
        }
    }

    let mut keys: Vec<String> = groups.keys().cloned().collect();
    keys.sort();
    let mut csv_rows = vec![vec![
        "blake3".to_string(),
        "sha256".to_string(),
        "first_path".to_string(),
        "count".to_string(),
    ]];
    let mut index_items = Vec::new();
    for k in &keys {
        let (sha, paths) = &groups[k];
        csv_rows.push(vec![
            k.clone(),
            sha.clone(),
            paths[0].clone(),
            paths.len().to_string(),
        ]);
        let mut obj = BTreeMap::new();
        obj.insert("blake3".to_string(), JsonValue::String(k.clone()));
        obj.insert("paths".to_string(), JsonValue::Array(paths.iter().cloned().map(JsonValue::String).collect()));
        obj.insert("sha256".to_string(), JsonValue::String(sha.clone()));
        index_items.push(JsonValue::Object(obj));
    }

    let unique = keys.len();
    let dups = files.len() - unique;
    let mut root = BTreeMap::new();
    root.insert("duplicates".to_string(), JsonValue::Int(dups as i64));
    root.insert("groups".to_string(), JsonValue::Array(index_items));
    root.insert("unique".to_string(), JsonValue::Int(unique as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("dedup_index.json", &js).await?;
    cx.work.write("unique_records.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    println!("snapshots={} unique={} duplicates={}", files.len(), unique, dups);
    Ok(())
}
