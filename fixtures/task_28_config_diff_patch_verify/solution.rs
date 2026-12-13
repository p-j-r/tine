use tine_std::prelude::*;
use tine_std::diff::DiffTag;

pub async fn run(cx: Cx) -> Result<()> {
    let base_files: Vec<String> = cx.repo.glob("base/*.conf").await?;
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    let mut entries = Vec::new();
    let mut all_verified = true;

    for bpath in &base_files {
        let name = tine_std::path::file_name(bpath).unwrap_or("unknown");
        let tpath = tine_std::path::join("target", name)?;
        let old = cx.repo.read_to_string(bpath).await?;
        let new = cx.repo.read_to_string(&tpath).await?;
        let lines = tine_std::diff::diff_lines(&old, &new);
        let mut ins = 0usize;
        let mut del = 0usize;
        for dl in &lines {
            match dl.tag {
                DiffTag::Insert => ins += 1,
                DiffTag::Delete => del += 1,
                DiffTag::Equal => {}
            }
        }
        insertions += ins;
        deletions += del;
        let udiff = tine_std::diff::unified_diff(&old, &new, bpath, &tpath);
        let patched = tine_std::diff::apply_patch(&old, &udiff)?;
        let verified = patched == new;
        if !verified {
            all_verified = false;
        }
        let out_rel = tine_std::path::join("applied", name)?;
        cx.work.write(&out_rel, &patched).await?;

        let mut obj = BTreeMap::new();
        obj.insert("deletions".to_string(), JsonValue::Int(del as i64));
        obj.insert("file".to_string(), JsonValue::String(name.to_string()));
        obj.insert("insertions".to_string(), JsonValue::Int(ins as i64));
        obj.insert("verified".to_string(), JsonValue::Bool(verified));
        entries.push(JsonValue::Object(obj));
    }

    let mut root = BTreeMap::new();
    root.insert("all_verified".to_string(), JsonValue::Bool(all_verified));
    root.insert("entries".to_string(), JsonValue::Array(entries));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("diff_report.json", &js).await?;
    println!("files={} insertions={} deletions={}", base_files.len(), insertions, deletions);
    Ok(())
}
