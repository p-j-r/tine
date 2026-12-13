use tine_std::prelude::*;

fn levenshtein_bytes(a: Vec<u8>, b: Vec<u8>) -> usize {
    let n = a.len();
    let m = b.len();
    let mut prev: Vec<usize> = (0..=m).collect();
    let mut curr: Vec<usize> = vec![0; m + 1];
    for i in 1..=n {
        curr[0] = i;
        for j in 1..=m {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            let del = prev[j] + 1;
            let ins = curr[j - 1] + 1;
            let sub = prev[j - 1] + cost;
            curr[j] = del.min(ins).min(sub);
        }
        for j in 0..=m {
            prev[j] = curr[j];
        }
    }
    prev[m]
}

fn score_edit_distance_matrix(
    targets: Vec<String>,
    candidates: Vec<String>,
    passes: usize,
) -> Vec<(String, String, usize)> {
    let mut out = Vec::with_capacity(targets.len());
    for t in targets {
        let mut best_cand = String::new();
        let mut best_dist = usize::MAX;
        for c in &candidates {
            let mut d = 0usize;
            for _ in 0..passes {
                d = levenshtein_bytes(t.as_bytes().to_vec(), c.as_bytes().to_vec());
            }
            if d < best_dist || (d == best_dist && c < &best_cand) {
                best_dist = d;
                best_cand = c.clone();
            }
        }
        out.push((t, best_cand, best_dist));
    }
    out
}

pub async fn run(cx: Cx) -> Result<()> {
    let raw_t = cx.repo.read_to_string("corpus/targets.txt").await?;
    let raw_c = cx.repo.read_to_string("corpus/candidates.txt").await?;
    let targets: Vec<String> = raw_t.lines().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    let candidates: Vec<String> = raw_c.lines().map(|s| s.trim()).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();

    let alignments = score_edit_distance_matrix(targets, candidates, 3);
    let mut total_dist = 0usize;
    let mut csv_rows = vec![vec![
        "target".to_string(),
        "best_candidate".to_string(),
        "distance".to_string(),
    ]];
    for (t, c, d) in &alignments {
        total_dist += *d;
        csv_rows.push(vec![t.clone(), c.clone(), d.to_string()]);
    }
    cx.work.write("alignment_scores.csv", &tine_std::csv::to_csv(&csv_rows)?).await?;
    println!("targets={} total_dist={}", alignments.len(), total_dist);
    Ok(())
}
