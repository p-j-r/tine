use tine_std::prelude::*;

fn cross_join_and_rank(
    users: Vec<(String, String, i64)>,
    events: Vec<(String, i64)>,
    sweeps: usize,
) -> Vec<(String, String, i64)> {
    let mut scores: Vec<i64> = Vec::with_capacity(users.len());
    for (_, tier, base) in &users {
        let mut s = *base;
        for (seg, weight) in &events {
            if seg == tier {
                s += *weight * 3;
            } else {
                s += *weight;
            }
        }
        scores.push(s);
    }

    let n = scores.len();
    for step in 0..sweeps {
        let prev = scores.clone();
        for i in 0..n {
            let neighbor = prev[(i + step + 1) % n];
            scores[i] = scores[i] + (neighbor % 11);
        }
    }

    let mut ranked: Vec<(String, String, i64)> = Vec::with_capacity(n);
    for (i, (uid, tier, _)) in users.into_iter().enumerate() {
        ranked.push((uid, tier, scores[i]));
    }
    ranked.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    ranked
}

pub async fn run(cx: Cx) -> Result<()> {
    let urows = tine_std::csv::parse_with_headers(&cx.repo.read_to_string("data/users.csv").await?)?;
    let edoc = tine_std::json::parse(&cx.repo.read_to_string("data/events.json").await?)?;
    let mut users = Vec::new();
    for r in &urows {
        users.push((
            r.get("user_id").cloned().unwrap_or_default(),
            r.get("tier").cloned().unwrap_or_default(),
            r.get("base_score").and_then(|s| s.parse().ok()).unwrap_or(0),
        ));
    }
    let mut events = Vec::new();
    if let Some(arr) = edoc.as_array() {
        for ev in arr {
            events.push((
                ev["segment"].as_str().unwrap_or("").to_string(),
                ev["weight"].as_i64().unwrap_or(0),
            ));
        }
    }

    let ranked = cross_join_and_rank(users, events, 25);
    let mut csv_rows = vec![vec![
        "user_id".to_string(),
        "tier".to_string(),
        "score".to_string(),
    ]];
    for (uid, tier, score) in &ranked {
        csv_rows.push(vec![uid.clone(), tier.clone(), score.to_string()]);
    }
    cx.work.write("ranked_users.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;

    let mut top_5 = Vec::new();
    for (uid, tier, score) in ranked.iter().take(5) {
        let mut o = BTreeMap::new();
        o.insert("score".to_string(), JsonValue::Int(*score));
        o.insert("tier".to_string(), JsonValue::String(tier.clone()));
        o.insert("user_id".to_string(), JsonValue::String(uid.clone()));
        top_5.push(JsonValue::Object(o));
    }
    let mut root = BTreeMap::new();
    root.insert("top_5".to_string(), JsonValue::Array(top_5));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("top_5.json", &js).await?;
    println!("users={} top_user={} top_score={}", ranked.len(), ranked[0].0, ranked[0].2);
    Ok(())
}
