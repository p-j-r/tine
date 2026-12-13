function verifyAndMineChain(seed, rounds, blocks, powPrefix) {
  let cur = seed;
  let allValid = true;
  for (const [payload, expected] of blocks) {
    for (let r = 0; r < rounds; r++) {
      cur = TineHash.sha256_str(`${cur}:${payload}:${r}`);
    }
    if (cur !== expected) allValid = false;
  }
  let nonce = 0;
  while (nonce < 1000000) {
    const cand = TineHash.sha256_str(`${cur}:${nonce}`);
    if (cand.startsWith(powPrefix)) break;
    nonce += 1;
  }
  return [allValid, cur, nonce];
}

async function run(cx) {
  const chainDoc = TineJson.parse(await cx.repo.read_to_string("chain/blocks.json"));
  const policyDoc = TineJson.parse(await cx.repo.read_to_string("chain/policy.json"));
  const blocks = (chainDoc.blocks ?? []).map((b) => [b.payload, b.expected_hash]);
  const [allValid, tip, nonce] = verifyAndMineChain(chainDoc.seed, chainDoc.rounds, blocks, policyDoc.pow_prefix);
  await cx.work.write("chain_audit.json", `${TineJson.to_string({ all_valid: allValid, pow_nonce: nonce, tip_hash: tip })}\n`);
  console.log(`valid=${allValid} pow_nonce=${nonce} tip_prefix=${tip.slice(0, 12)}`);
}
