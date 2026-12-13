use tine_std::prelude::*;

fn verify_and_mine_chain(
    seed: String,
    rounds: usize,
    blocks: Vec<(String, String)>,
    pow_prefix: String,
) -> (bool, String, u64) {
    let mut cur = seed;
    let mut all_valid = true;
    for (payload, expected) in &blocks {
        for r in 0..rounds {
            let input = format!("{cur}:{payload}:{r}");
            cur = tine_std::hash::sha256_str(&input);
        }
        if &cur != expected {
            all_valid = false;
        }
    }
    let mut nonce = 0u64;
    let mut pow_hash = String::new();
    while nonce < 1_000_000 {
        let cand = tine_std::hash::sha256_str(&format!("{cur}:{nonce}"));
        if cand.starts_with(&pow_prefix) {
            pow_hash = cand;
            break;
        }
        nonce += 1;
    }
    let _ = pow_hash;
    (all_valid, cur, nonce)
}

pub async fn run(cx: Cx) -> Result<()> {
    let chain_doc = tine_std::json::parse(&cx.repo.read_to_string("chain/blocks.json").await?)?;
    let policy_doc = tine_std::json::parse(&cx.repo.read_to_string("chain/policy.json").await?)?;
    let seed = chain_doc["seed"].as_str().unwrap_or("").to_string();
    let rounds = chain_doc["rounds"].as_u64().unwrap_or(1) as usize;
    let pow_prefix = policy_doc["pow_prefix"].as_str().unwrap_or("00").to_string();

    let mut blocks = Vec::new();
    if let Some(arr) = chain_doc["blocks"].as_array() {
        for b in arr {
            blocks.push((
                b["payload"].as_str().unwrap_or("").to_string(),
                b["expected_hash"].as_str().unwrap_or("").to_string(),
            ));
        }
    }

    let (all_valid, tip, nonce) = verify_and_mine_chain(seed, rounds, blocks, pow_prefix);
    let tip_prefix: String = tip.chars().take(12).collect();

    let mut root = BTreeMap::new();
    root.insert("all_valid".to_string(), JsonValue::Bool(all_valid));
    root.insert("pow_nonce".to_string(), JsonValue::Int(nonce as i64));
    root.insert("tip_hash".to_string(), JsonValue::String(tip));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("chain_audit.json", &js).await?;
    println!("valid={all_valid} pow_nonce={nonce} tip_prefix={tip_prefix}");
    Ok(())
}
