use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let mut turns = cx.transcript.read().await?;
    let round = turns
        .last()
        .and_then(|t| t.parts.first())
        .and_then(|p| p["round"].as_i64())
        .unwrap_or(0)
        + 1;

    let vote_files: Vec<String> = cx.repo.glob("votes/*.json").await?;
    let mut tally: BTreeMap<String, i64> = BTreeMap::new();
    for vf in &vote_files {
        let vdoc = tine_std::json::parse(&cx.repo.read_to_string(vf).await?)?;
        let cand = vdoc["candidate"].as_str().unwrap_or("none").to_string();
        let c = tally.get(&cand).copied().unwrap_or(0);
        tally.insert(cand, c + 1);
    }

    let mut winner = String::from("none");
    let mut best_votes = -1i64;
    for (cand, cnt) in &tally {
        if *cnt > best_votes {
            best_votes = *cnt;
            winner = cand.clone();
        }
    }

    let ts = cx.clock.now().await?;
    let mut next_obj = BTreeMap::new();
    next_obj.insert("leader".to_string(), JsonValue::String(winner.clone()));
    next_obj.insert("round".to_string(), JsonValue::Int(round));
    next_obj.insert("updated_at".to_string(), JsonValue::Int(ts as i64));
    let next_part = JsonValue::Object(next_obj);
    turns.push(TranscriptTurn::new("t1", "assistant", vec![next_part.clone()]));

    let prop = cx.transcript.propose_edits(turns).await?;
    let accepted = prop.is_adopted();
    let persisted = cx.transcript.read().await?;
    let stats = cx.transcript.stats().await?;
    let latest_state = persisted
        .last()
        .and_then(|t| t.parts.first())
        .cloned()
        .unwrap_or(next_part);
    let judge_input = tine_std::json::to_string(&latest_state);
    let resp = cx
        .judge
        .ask(
            JsonValue::String(judge_input),
            vec![JudgeQuestion::noul("quorum", "Was consensus quorum reached?")],
            None,
        )
        .await?;

    let mut out_obj = BTreeMap::new();
    out_obj.insert("accepted".to_string(), JsonValue::Bool(accepted));
    out_obj.insert("leader".to_string(), JsonValue::String(winner.clone()));
    out_obj.insert(
        "preserved_tokens".to_string(),
        JsonValue::Int(stats.preserved_prefix_tokens as i64),
    );
    out_obj.insert("quorum".to_string(), JsonValue::Bool(resp.all_yes()));
    out_obj.insert("round".to_string(), JsonValue::Int(round));
    out_obj.insert("sha256".to_string(), JsonValue::String(prop.sha256));
    out_obj.insert("turn_count".to_string(), JsonValue::Int(persisted.len() as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(out_obj));
    js.push('\n');
    cx.work.write("consensus_state.json", &js).await?;
    println!("accepted={accepted} round={round} leader={winner}");
    Ok(())
}
