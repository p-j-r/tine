use tine_std::prelude::*;

fn compute_shortest_paths(
    edges: Vec<(String, String, i64)>,
    queries: Vec<(String, String)>,
    sweeps: usize,
) -> Vec<(String, String, i64)> {
    let mut node_set: BTreeSet<String> = BTreeSet::new();
    for (u, v, _) in &edges {
        node_set.insert(u.clone());
        node_set.insert(v.clone());
    }
    for (u, v) in &queries {
        node_set.insert(u.clone());
        node_set.insert(v.clone());
    }
    let nodes: Vec<String> = node_set.into_iter().collect();
    let mut idx_map: BTreeMap<String, usize> = BTreeMap::new();
    for (i, n) in nodes.iter().enumerate() {
        idx_map.insert(n.clone(), i);
    }

    let n = nodes.len();
    let inf: i64 = 1_000_000_000_000;
    let mut dist = vec![vec![inf; n]; n];
    for i in 0..n {
        dist[i][i] = 0;
    }
    for (u, v, w) in &edges {
        let iu = idx_map[u];
        let iv = idx_map[v];
        if *w < dist[iu][iv] {
            dist[iu][iv] = *w;
        }
    }

    for _ in 0..sweeps {
        for k in 0..n {
            for i in 0..n {
                let dik = dist[i][k];
                if dik >= inf {
                    continue;
                }
                for j in 0..n {
                    let dkj = dist[k][j];
                    if dkj < inf {
                        let cand = dik + dkj;
                        if cand < dist[i][j] {
                            dist[i][j] = cand;
                        }
                    }
                }
            }
        }
    }

    let mut out = Vec::with_capacity(queries.len());
    for (u, v) in queries {
        let iu = idx_map[&u];
        let iv = idx_map[&v];
        let d = if dist[iu][iv] >= inf { -1 } else { dist[iu][iv] };
        out.push((u, v, d));
    }
    out
}

pub async fn run(cx: Cx) -> Result<()> {
    let edge_rows = tine_std::csv::parse_with_headers(&cx.repo.read_to_string("graph/edges.csv").await?)?;
    let query_rows = tine_std::csv::parse_with_headers(&cx.repo.read_to_string("graph/queries.csv").await?)?;
    let mut edges = Vec::new();
    for r in &edge_rows {
        let s = r.get("src").cloned().unwrap_or_default();
        let d = r.get("dst").cloned().unwrap_or_default();
        let w: i64 = r.get("weight").and_then(|x| x.parse().ok()).unwrap_or(0);
        edges.push((s, d, w));
    }
    let mut queries = Vec::new();
    for r in &query_rows {
        let s = r.get("src").cloned().unwrap_or_default();
        let d = r.get("dst").cloned().unwrap_or_default();
        queries.push((s, d));
    }

    let results = compute_shortest_paths(edges, queries, 10);
    let mut reachable = 0usize;
    let mut sum_dist = 0i64;
    let mut arr = Vec::new();
    for (u, v, d) in &results {
        if *d >= 0 {
            reachable += 1;
            sum_dist += *d;
        }
        let mut o = BTreeMap::new();
        o.insert("distance".to_string(), JsonValue::Int(*d));
        o.insert("dst".to_string(), JsonValue::String(v.clone()));
        o.insert("src".to_string(), JsonValue::String(u.clone()));
        arr.push(JsonValue::Object(o));
    }

    let mut root = BTreeMap::new();
    root.insert("answers".to_string(), JsonValue::Array(arr));
    root.insert("reachable".to_string(), JsonValue::Int(reachable as i64));
    root.insert("sum_dist".to_string(), JsonValue::Int(sum_dist));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("graph_paths.json", &js).await?;
    println!("queries={} reachable={} sum_dist={}", results.len(), reachable, sum_dist);
    Ok(())
}
