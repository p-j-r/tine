use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let rel = cx.repo.subdir("release").await?.read_only();
    let manifest = rel.read_to_string("manifest.json").await?;
    let changelog = rel.read_to_string("changelog.md").await?;
    let state = format!("manifest={manifest}\nchangelog={changelog}");
    let questions = vec![
        "Are all tests passing?".to_string(),
        "Is the changelog complete?".to_string(),
    ];
    let verdicts = cx.judge.ask(&state, questions).await?;
    let ts = cx.clock.now().await?;
    let approved = verdicts.all_yes();

    let mut v_arr = Vec::new();
    for v in verdicts.items() {
        let mut o = BTreeMap::new();
        o.insert("answer".to_string(), JsonValue::Bool(v.answer));
        o.insert("question".to_string(), JsonValue::String(v.question.clone()));
        o.insert("reason".to_string(), JsonValue::String(v.reason.clone()));
        v_arr.push(JsonValue::Object(o));
    }

    let mut root = BTreeMap::new();
    root.insert("approved".to_string(), JsonValue::Bool(approved));
    root.insert("timestamp_ms".to_string(), JsonValue::Int(ts as i64));
    root.insert("verdicts".to_string(), JsonValue::Array(v_arr));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("release_gate.json", &js).await?;
    println!("approved={approved} ts={ts}");
    Ok(())
}
