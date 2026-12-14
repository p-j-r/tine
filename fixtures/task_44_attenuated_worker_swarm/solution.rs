use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let sub = cx.repo.subdir("modules").await?.read_only();
    let entries = sub.read_dir(".").await?;
    let mut handles = Vec::new();
    for ent in &entries {
        if ent.is_file {
            let cap = sub.file(&ent.name).await?.read_only();
            let task = Task::new(format!("Inspect module {}", ent.name))
                .budget_microusd(250_000)
                .grant(cap);
            handles.push(cx.agents.spawn(task).await?);
        }
    }
    if !handles.is_empty() {
        cx.agents.send(&handles[0], "prioritize deterministic bounds".to_string()).await?;
    }

    let total = handles.len();
    let (_idx, first_rep, remaining) = join_any(handles).await?;
    let rest = join_all(remaining).await;

    let mut summaries = vec![JsonValue::String(first_rep.summary().to_string())];
    for r in &rest {
        if let Ok(rep) = r {
            summaries.push(JsonValue::String(rep.summary().to_string()));
        }
    }

    let mut turns = cx.transcript.read().await?;
    let epoch = turns
        .last()
        .and_then(|t| t.parts.first())
        .and_then(|p| p["epoch"].as_i64())
        .unwrap_or(0)
        + 1;
    let ts = cx.clock.now().await?;

    let mut prop = BTreeMap::new();
    prop.insert("epoch".to_string(), JsonValue::Int(epoch));
    prop.insert("updated_at".to_string(), JsonValue::Int(ts as i64));
    turns.push(TranscriptTurn::new(
        "t1",
        "assistant",
        vec![JsonValue::Object(prop)],
    ));
    let proposal = cx.transcript.propose_edits(turns).await?;
    let proposal_accepted = proposal.is_adopted();

    let mut root = BTreeMap::new();
    root.insert("proposal_accepted".to_string(), JsonValue::Bool(proposal_accepted));
    root.insert("summaries".to_string(), JsonValue::Array(summaries));
    root.insert("timestamp_ms".to_string(), JsonValue::Int(ts as i64));
    root.insert("workers".to_string(), JsonValue::Int(total as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("swarm_coordination.json", &js).await?;
    println!("workers={total} proposal_accepted={proposal_accepted}");
    Ok(())
}
