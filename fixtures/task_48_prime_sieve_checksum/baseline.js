function sieveAndChecksum(limit, modulus, window) {
  const isPrime = new Uint8Array(limit + 1);
  isPrime.fill(1);
  isPrime[0] = 0;
  if (limit >= 1) isPrime[1] = 0;
  for (let p = 2; p * p <= limit; p++) {
    if (isPrime[p]) {
      for (let m = p * p; m <= limit; m += p) isPrime[m] = 0;
    }
  }
  const primes = [];
  for (let i = 2; i <= limit; i++) {
    if (isPrime[i]) primes.push(BigInt(i));
  }
  let twinPrimes = 0;
  for (let i = 1; i < primes.length; i++) {
    if (primes[i] - primes[i - 1] === 2n) twinPrimes += 1;
  }
  const modB = BigInt(modulus);
  let acc = 0n;
  if (primes.length >= window && window > 0) {
    let wsum = 0n;
    for (let i = 0; i < window; i++) wsum += primes[i];
    acc = (acc * 131n + (wsum % modB)) % modB;
    for (let i = window; i < primes.length; i++) {
      wsum = wsum + primes[i] - primes[i - window];
      acc = (acc * 131n + (wsum % modB)) % modB;
    }
  }
  return [primes.length, twinPrimes, Number(acc)];
}

async function run(cx) {
  const params = TineJson.parse(await cx.repo.read_to_string("config/sieve_params.json"));
  const tag = (await cx.repo.read_to_string("config/tag.txt")).trim();
  const [primeCount, twinCount, checksum] = sieveAndChecksum(params.limit, params.modulus, params.window);
  const root = { checksum, primes: primeCount, tag, twin_primes: twinCount };
  await cx.work.write("sieve_report.json", `${TineJson.to_string(root)}\n`);
  console.log(`primes=${primeCount} twin_primes=${twinCount} checksum=${checksum}`);
}
