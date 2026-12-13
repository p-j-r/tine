use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let raw_msgs = cx.repo.read_to_string("dlq/messages.jsonl").await?;
    let policy_doc = tine_std::json::parse(&cx.repo.read_to_string("dlq/retry_policy.json").await?)?;
    let mut retryable: HashSet<String> = HashSet::new();
    if let Some(arr) = policy_doc["retryable"].as_array() {
        for v in arr {
            if let Some(s) = v.as_str() {
                retryable.insert(s.to_string());
            }
        }
    }

    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    let mut total = 0usize;
    for line in raw_msgs.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg = tine_std::json::parse(trimmed)?;
        let code = msg["error_code"].as_str().unwrap_or("UNKNOWN").to_string();
        let cur = counts.get(&code).copied().unwrap_or(0);
        counts.insert(code, cur + 1);
        total += 1;
    }

    let mut poison_codes: Vec<String> = Vec::new();
    let mut handles = Vec::new();
    for (code, cnt) in &counts {
        if !retryable.contains(code.as_str()) {
            let task = Task::new(format!("Triage poison-pill DLQ error_code {code} (count={cnt})"))
                .budget_microusd(200_000);
            handles.push(cx.agents.spawn(task).await?);
            poison_codes.push(code.clone());
        }
    }

    let reports = join_all(handles).await;
    let mut poison = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        if let Ok(rep) = res {
            let code = &poison_codes[idx];
            let mut obj = BTreeMap::new();
            obj.insert("action".to_string(), rep.data()["action"].clone());
            obj.insert("count".to_string(), JsonValue::Int(counts.get(code).copied().unwrap_or(0)));
            obj.insert("error_code".to_string(), JsonValue::String(code.clone()));
            obj.insert("summary".to_string(), JsonValue::String(rep.summary().to_string()));
            poison.push(JsonValue::Object(obj));
        }
    }

    let mut counts_obj = BTreeMap::new();
    for (k, v) in &counts {
        counts_obj.insert(k.clone(), JsonValue::Int(*v));
    }
    let mut root = BTreeMap::new();
    root.insert("counts".to_string(), JsonValue::Object(counts_obj));
    root.insert("poison_pills".to_string(), JsonValue::Array(poison));
    let mut out = tine_std::json::to_string(&JsonValue::Object(root));
    out.push('\n');
    cx.work.write("dlq_triage.json", &out).await?;
    println!("messages={} poison_groups={}", total, poison_codes.len());
    Ok(())
}
