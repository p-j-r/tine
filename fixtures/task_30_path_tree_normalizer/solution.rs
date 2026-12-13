use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let raw = cx.repo.read_to_string("raw_paths.txt").await?;
    let rules = tine_std::json::parse(&cx.repo.read_to_string("rules.json").await?)?;
    let pattern = rules["pattern"].as_str().unwrap_or("**/*");

    let mut valid_set: BTreeSet<String> = BTreeSet::new();
    let mut rejected: Vec<String> = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match tine_std::path::normalize(trimmed) {
            Ok(norm) => {
                valid_set.insert(norm);
            }
            Err(_) => {
                rejected.push(trimmed.to_string());
            }
        }
    }

    let mut csv_rows = vec![vec![
        "path".to_string(),
        "parent".to_string(),
        "stem".to_string(),
        "ext".to_string(),
        "matches_pattern".to_string(),
    ]];
    let mut matched = 0usize;
    for p in &valid_set {
        let parent = tine_std::path::parent(p).unwrap_or(".").to_string();
        let stem = tine_std::path::file_stem(p).unwrap_or("").to_string();
        let ext = tine_std::path::extension(p).unwrap_or("").to_string();
        let m = tine_std::path::glob_match(pattern, p)?;
        if m {
            matched += 1;
        }
        csv_rows.push(vec![p.clone(), parent, stem, ext, m.to_string()]);
    }

    cx.work.write("clean_paths.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    let mut rej_txt = rejected.join("\n");
    if !rej_txt.is_empty() {
        rej_txt.push('\n');
    }
    cx.work.write("rejected_paths.txt", &rej_txt).await?;
    println!("valid={} rejected={} matched={}", valid_set.len(), rejected.len(), matched);
    Ok(())
}
