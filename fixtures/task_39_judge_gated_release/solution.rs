use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let rel = cx.repo.subdir("release").await?.read_only();
    let manifest = rel.read_to_string("manifest.json").await?;
    let changelog = rel.read_to_string("changelog.md").await?;
    let state = format!("manifest={manifest}\nchangelog={changelog}");
    let questions = vec![
        JudgeQuestion::noul("tests", "Are all tests passing?"),
        JudgeQuestion::noul("changelog", "Is the changelog complete?"),
    ];
    let resp = cx.judge.ask(JsonValue::String(state), questions, None).await?;
    let ts = cx.clock.now().await?;
    let approved = resp.all_yes();

    let mut a_arr = Vec::new();
    for (id, a) in &resp.answers {
        let mut o = BTreeMap::new();
        o.insert("id".to_string(), JsonValue::String(id.clone()));
        o.insert("type".to_string(), JsonValue::String(a.kind.clone()));
        o.insert("answer".to_string(), a.answer.clone());
        o.insert("prob".to_string(), JsonValue::Float(a.prob));
        a_arr.push(JsonValue::Object(o));
    }

    let mut root = BTreeMap::new();
    root.insert("answers".to_string(), JsonValue::Array(a_arr));
    root.insert("approved".to_string(), JsonValue::Bool(approved));
    root.insert("timestamp_ms".to_string(), JsonValue::Int(ts as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("release_gate.json", &js).await?;
    println!("approved={approved} ts={ts}");
    Ok(())
}
