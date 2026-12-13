use tine_std::prelude::*;

fn sieve_and_checksum(limit: usize, modulus: u64, window: usize) -> (usize, usize, u64) {
    let mut is_prime = vec![true; limit + 1];
    is_prime[0] = false;
    if limit >= 1 {
        is_prime[1] = false;
    }
    let mut p = 2usize;
    while p * p <= limit {
        if is_prime[p] {
            let mut m = p * p;
            while m <= limit {
                is_prime[m] = false;
                m += p;
            }
        }
        p += 1;
    }

    let mut primes: Vec<u64> = Vec::new();
    for i in 2..=limit {
        if is_prime[i] {
            primes.push(i as u64);
        }
    }

    let mut twin_primes = 0usize;
    for i in 1..primes.len() {
        if primes[i] - primes[i - 1] == 2 {
            twin_primes += 1;
        }
    }

    let mut acc = 0u64;
    if primes.len() >= window && window > 0 {
        let mut wsum: u64 = 0;
        for i in 0..window {
            wsum += primes[i];
        }
        acc = (acc * 131 + (wsum % modulus)) % modulus;
        for i in window..primes.len() {
            wsum = wsum + primes[i] - primes[i - window];
            acc = (acc * 131 + (wsum % modulus)) % modulus;
        }
    }
    (primes.len(), twin_primes, acc)
}

pub async fn run(cx: Cx) -> Result<()> {
    let params = tine_std::json::parse(&cx.repo.read_to_string("config/sieve_params.json").await?)?;
    let tag = cx.repo.read_to_string("config/tag.txt").await?.trim().to_string();
    let limit = params["limit"].as_u64().unwrap_or(1000) as usize;
    let modulus = params["modulus"].as_u64().unwrap_or(1_000_000_007);
    let window = params["window"].as_u64().unwrap_or(5) as usize;

    let (prime_count, twin_count, checksum) = sieve_and_checksum(limit, modulus, window);

    let mut root = BTreeMap::new();
    root.insert("checksum".to_string(), JsonValue::Int(checksum as i64));
    root.insert("primes".to_string(), JsonValue::Int(prime_count as i64));
    root.insert("tag".to_string(), JsonValue::String(tag));
    root.insert("twin_primes".to_string(), JsonValue::Int(twin_count as i64));
    let mut js = tine_std::json::to_string(&JsonValue::Object(root));
    js.push('\n');
    cx.work.write("sieve_report.json", &js).await?;
    println!("primes={prime_count} twin_primes={twin_count} checksum={checksum}");
    Ok(())
}
