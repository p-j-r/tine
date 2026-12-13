use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let re = Regex::new(r"^[A-Z][A-Z0-9_]*$")?;
    let def_rows = tine_std::csv::parse_with_headers(&cx.repo.read_to_string("env/defaults.csv").await?)?;
    let over_doc = tine_std::json::parse(&cx.repo.read_to_string("overrides/prod.json").await?)?;

    let mut merged: BTreeMap<String, JsonValue> = BTreeMap::new();
    let mut invalid = 0usize;

    for row in &def_rows {
        let k = row.get("key").cloned().unwrap_or_default();
        let v = row.get("value").cloned().unwrap_or_default();
        if re.is_match(&k) {
            merged.insert(k, JsonValue::String(v));
        } else {
            invalid += 1;
        }
    }
    if let Some(obj) = over_doc.as_object() {
        for (k, v) in obj {
            if re.is_match(k) {
                merged.insert(k.clone(), JsonValue::String(v.as_str().unwrap_or("").to_string()));
            } else {
                invalid += 1;
            }
        }
    }

    let env_val = JsonValue::Object(merged.clone());
    let fingerprint = tine_std::hash::sha256_str(&tine_std::json::to_string(&env_val));
    let prefix: String = fingerprint.chars().take(12).collect();

    let mut root = BTreeMap::new();
    root.insert("env".to_string(), env_val);
    root.insert("invalid".to_string(), JsonValue::Int(invalid as i64));
    root.insert("sha256".to_string(), JsonValue::String(fingerprint));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("merged_env.json", &js).await?;
    println!("keys={} invalid={} sha256_prefix={}", merged.len(), invalid, prefix);
    Ok(())
}
