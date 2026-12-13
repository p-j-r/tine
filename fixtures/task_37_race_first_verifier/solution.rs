use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let sub = cx.repo.subdir("mirrors").await?.read_only();
    let entries = sub.read_dir(".").await?;
    let mut handles = Vec::new();
    for ent in &entries {
        if ent.is_file {
            let cap = sub.file(&ent.name).await?.read_only();
            let task = Task::new(format!("Verify mirror {}", ent.name))
                .budget_microusd(200_000)
                .grant(cap);
            handles.push(cx.agents.spawn(task).await?);
        }
    }

    let (first_idx, first_rep, remaining) = join_any(handles).await?;
    let rest = join_all(remaining).await;
    let mut total_ok = if first_rep.ok() { 1usize } else { 0usize };
    let mut summaries = vec![JsonValue::String(first_rep.summary().to_string())];
    for res in &rest {
        if let Ok(rep) = res {
            if rep.ok() {
                total_ok += 1;
            }
            summaries.push(JsonValue::String(rep.summary().to_string()));
        }
    }

    let mut root = BTreeMap::new();
    root.insert("first_index".to_string(), JsonValue::Int(first_idx as i64));
    root.insert("first_summary".to_string(), JsonValue::String(first_rep.summary().to_string()));
    root.insert("summaries".to_string(), JsonValue::Array(summaries));
    root.insert("total_ok".to_string(), JsonValue::Int(total_ok as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("race_result.json", &js).await?;
    println!("first={} total_ok={}", first_rep.summary(), total_ok);
    Ok(())
}
