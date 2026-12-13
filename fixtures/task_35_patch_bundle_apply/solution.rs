use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let patches: Vec<String> = cx.repo.glob("patches/*.patch").await?;
    let mut receipts = Vec::new();
    for pp in &patches {
        let stem = tine_std::path::file_stem(pp).unwrap_or("unknown");
        let src_path = format!("src/{stem}.txt");
        let base = cx.repo.read_to_string(&src_path).await?;
        let patch = cx.repo.read_to_string(pp).await?;
        let patched = tine_std::diff::apply_patch(&base, &patch)?;
        let out_rel = format!("patched/{stem}.txt");
        cx.work.write(&out_rel, &patched).await?;

        let mut obj = BTreeMap::new();
        obj.insert("blake3".to_string(), JsonValue::String(tine_std::hash::blake3_str(&patched)));
        obj.insert("file".to_string(), JsonValue::String(out_rel));
        obj.insert("sha256".to_string(), JsonValue::String(tine_std::hash::sha256_str(&patched)));
        receipts.push(JsonValue::Object(obj));
    }
    let mut root = BTreeMap::new();
    root.insert("files".to_string(), JsonValue::Array(receipts));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("bundle_receipt.json", &js).await?;
    println!("patched={}", patches.len());
    Ok(())
}
