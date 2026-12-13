use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let v1_files: Vec<String> = cx.repo.glob("schemas/v1/*.json").await?;
    let mut drifted = 0usize;
    let mut entries = Vec::new();
    let mut full_patch = String::new();

    for p1 in &v1_files {
        let name = tine_std::path::file_name(p1).unwrap_or("unknown");
        let p2 = tine_std::path::join("schemas/v2", name)?;
        let c1 = tine_std::json::to_string_pretty(&tine_std::json::parse(&cx.repo.read_to_string(p1).await?)?);
        let c2 = tine_std::json::to_string_pretty(&tine_std::json::parse(&cx.repo.read_to_string(&p2).await?)?);
        let h1 = tine_std::hash::blake3_str(&c1);
        let h2 = tine_std::hash::blake3_str(&c2);
        let changed = h1 != h2;
        if changed {
            drifted += 1;
            let mut s1 = c1.clone();
            s1.push('\n');
            let mut s2 = c2.clone();
            s2.push('\n');
            full_patch.push_str(&tine_std::diff::unified_diff(&s1, &s2, p1, &p2));
        }
        let mut obj = BTreeMap::new();
        obj.insert("changed".to_string(), JsonValue::Bool(changed));
        obj.insert("schema".to_string(), JsonValue::String(name.to_string()));
        obj.insert("v1_blake3".to_string(), JsonValue::String(h1));
        obj.insert("v2_blake3".to_string(), JsonValue::String(h2));
        entries.push(JsonValue::Object(obj));
    }

    let mut root = BTreeMap::new();
    root.insert("drifted".to_string(), JsonValue::Int(drifted as i64));
    root.insert("schemas".to_string(), JsonValue::Array(entries));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("schema_drift.json", &js).await?;
    cx.work.write("schema.patch", &full_patch).await?;
    println!("schemas={} drifted={}", v1_files.len(), drifted);
    Ok(())
}
