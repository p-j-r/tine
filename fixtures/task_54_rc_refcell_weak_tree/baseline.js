async function run(cx) {
  const csvRaw = await cx.repo.read_to_string("tree.csv");
  const rows = TineCsv.parse(csvRaw);
  const nodes = {};
  const order = [];
  for (const row of rows.slice(1)) {
    if (row.length < 3) continue;
    const [id, parentId, weightStr] = row;
    nodes[id] = {
      name: id,
      parent: parentId || null,
      weight: Number(weightStr),
      subtreeTotal: 0,
    };
    order.push(id);
  }
  const scaleRaw = await cx.repo.read_to_string("scale.txt");
  const factor = Number(scaleRaw.trim());
  for (const id of order) {
    const n = nodes[id];
    n.weight *= factor;
    let cur = n;
    while (cur) {
      cur.subtreeTotal += n.weight;
      cur = cur.parent ? nodes[cur.parent] : null;
    }
  }
  const rootTotal = nodes.root ? nodes.root.subtreeTotal : 0;
  const leafParent = nodes.cache && nodes.cache.parent ? nodes.cache.parent : "";
  const totals = {};
  for (const id of order) {
    totals[id] = nodes[id].subtreeTotal;
  }
  const outObj = {
    leaf_parent: leafParent,
    nodes: order.length,
    root_total: rootTotal,
    totals,
  };
  await cx.work.write("tree_rollup.json", `${TineJson.to_string(outObj)}\n`);
  console.log(`nodes=${order.length} root_total=${rootTotal} leaf_parent=${leafParent}`);
}
