use std::collections::BTreeMap;
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let paths = cx.repo.glob("items/*.txt").await?;
    let mut futs = Vec::new();
    for p in &paths {
        let (repo, path) = (&cx.repo, p.clone());
        futs.push(async move {
            let t = repo.read_to_string(&path).await?;
            let m = repo.metadata(&path).await?;
            Ok::<(String, u64), TineError>((t.trim().to_string(), m.len))
        });
    }
    let (mut items, mut total_bytes) = (Vec::new(), 0u64);
    for r in join_all(futs).await {
        let (t, sz) = r?;
        total_bytes += sz;
        items.push(JsonValue::String(t));
    }

    let get_item = async |idx: usize| -> Result<String> { cx.repo.read_to_string(&paths[idx]).await };
    let (_, first_r, rem) = join_any(vec![get_item(0), get_item(paths.len() - 1)]).await?;
    let rest = join_all(rem).await;
    let first = first_r?.trim().to_string();
    let mut last = first.clone();
    for r in rest { last = r?.trim().to_string(); }

    let mut obj = BTreeMap::new();
    obj.insert("first".to_string(), JsonValue::String(first.clone()));
    obj.insert("items".to_string(), JsonValue::Array(items));
    obj.insert("last".to_string(), JsonValue::String(last.clone()));
    obj.insert("reads".to_string(), JsonValue::Int(paths.len() as i64));
    obj.insert("total_bytes".to_string(), JsonValue::Int(total_bytes as i64));
    cx.work.write("join_summary.json", &format!("{}\n", tine_std::json::to_string(&JsonValue::Object(obj)))).await?;
    println!("reads={} total_bytes={total_bytes} first={first} last={last}", paths.len());
    Ok(())
}
