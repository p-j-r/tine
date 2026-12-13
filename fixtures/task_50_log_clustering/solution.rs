use tine_std::prelude::*;

fn normalize_token(tok: &str) -> String {
    if let Some((k, v)) = tok.split_once('=') {
        let nv = normalize_atom(v);
        return format!("{k}={nv}");
    }
    normalize_atom(tok)
}

fn normalize_atom(s: &str) -> String {
    if s.starts_with("0x") && s.len() > 2 && s[2..].chars().all(|c| c.is_ascii_hexdigit()) {
        return "<HEX>".to_string();
    }
    let core = s.trim_end_matches("ms");
    if !core.is_empty() && core.chars().all(|c| c.is_ascii_digit()) {
        if s.ends_with("ms") {
            return "<NUM>ms".to_string();
        }
        return "<NUM>".to_string();
    }
    s.to_string()
}

fn cluster_and_dedup_logs(lines: Vec<String>, jaccard_pct: usize) -> Vec<(String, usize)> {
    let mut prototypes: Vec<Vec<String>> = Vec::new();
    let mut templates: Vec<String> = Vec::new();
    let mut counts: Vec<usize> = Vec::new();

    for line in &lines {
        let toks: Vec<String> = line.split_whitespace().map(normalize_token).collect();
        let mut uniq: Vec<String> = Vec::new();
        for t in &toks {
            if !uniq.contains(t) {
                uniq.push(t.clone());
            }
        }
        let mut matched_idx: Option<usize> = None;
        for (idx, proto) in prototypes.iter().enumerate() {
            let mut common = 0usize;
            for t in &uniq {
                if proto.contains(t) {
                    common += 1;
                }
            }
            let union_len = uniq.len() + proto.len() - common;
            if union_len > 0 && common * 100 >= jaccard_pct * union_len {
                matched_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = matched_idx {
            counts[idx] += 1;
        } else {
            templates.push(toks.join(" "));
            prototypes.push(uniq);
            counts.push(1);
        }
    }

    let mut out: Vec<(String, usize)> = templates.into_iter().zip(counts).collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

pub async fn run(cx: Cx) -> Result<()> {
    let raw = cx.repo.read_to_string("logs/events.log").await?;
    let cfg = tine_std::json::parse(&cx.repo.read_to_string("logs/config.json").await?)?;
    let jaccard_pct = cfg["jaccard_pct"].as_u64().unwrap_or(70) as usize;
    let lines: Vec<String> = raw.lines().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    let total_lines = lines.len();

    let clusters = cluster_and_dedup_logs(lines, jaccard_pct);
    let top_count = clusters.first().map(|c| c.1).unwrap_or(0);
    let mut arr = Vec::new();
    for (tmpl, cnt) in &clusters {
        let mut o = BTreeMap::new();
        o.insert("count".to_string(), JsonValue::Int(*cnt as i64));
        o.insert("template".to_string(), JsonValue::String(tmpl.clone()));
        arr.push(JsonValue::Object(o));
    }
    let mut root = BTreeMap::new();
    root.insert("clusters".to_string(), JsonValue::Array(arr));
    root.insert("total_lines".to_string(), JsonValue::Int(total_lines as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("log_clusters.json", &js).await?;
    println!("lines={} clusters={} top_count={}", total_lines, clusters.len(), top_count);
    Ok(())
}
