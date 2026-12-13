use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};
use tine_std::prelude::*;

struct TreeNode {
    name: String,
    weight: i64,
    parent: Weak<RefCell<TreeNode>>,
    children: Vec<Rc<RefCell<TreeNode>>>,
    subtree_total: Cell<i64>,
}

pub async fn run(cx: Cx) -> Result<()> {
    let rows = tine_std::csv::parse(&cx.repo.read_to_string("tree.csv").await?)?;
    let mut nodes: BTreeMap<String, Rc<RefCell<TreeNode>>> = BTreeMap::new();
    let mut order = Vec::new();
    for r in rows.iter().skip(1) {
        if r.len() < 3 { continue; }
        let n = Rc::new(RefCell::new(TreeNode {
            name: r[0].clone(),
            weight: r[2].parse().unwrap_or(0),
            parent: Weak::new(),
            children: Vec::new(),
            subtree_total: Cell::new(0),
        }));
        if !r[1].is_empty() {
            if let Some(p) = nodes.get(&r[1]) {
                n.borrow_mut().parent = Rc::downgrade(p);
                p.borrow_mut().children.push(Rc::clone(&n));
            }
        }
        order.push(r[0].clone());
        nodes.insert(r[0].clone(), n);
    }

    let factor: i64 = cx.repo.read_to_string("scale.txt").await?.trim().parse().unwrap_or(1);
    for id in &order {
        if let Some(n) = nodes.get(id) {
            let scaled = { let mut b = n.borrow_mut(); b.weight *= factor; b.weight };
            let mut cur = Some(Rc::clone(n));
            while let Some(c) = cur {
                c.borrow().subtree_total.set(c.borrow().subtree_total.get() + scaled);
                cur = c.borrow().parent.upgrade();
            }
        }
    }

    let root_total = nodes.get("root").map(|r| r.borrow().subtree_total.get()).unwrap_or(0);
    let leaf_parent = nodes.get("cache").and_then(|c| c.borrow().parent.upgrade()).map(|p| p.borrow().name.clone()).unwrap_or_default();
    let mut totals = BTreeMap::new();
    for id in &order {
        if let Some(n) = nodes.get(id) { totals.insert(id.clone(), JsonValue::Int(n.borrow().subtree_total.get())); }
    }
    let mut obj = BTreeMap::new();
    obj.insert("leaf_parent".to_string(), JsonValue::String(leaf_parent.clone()));
    obj.insert("nodes".to_string(), JsonValue::Int(order.len() as i64));
    obj.insert("root_total".to_string(), JsonValue::Int(root_total));
    obj.insert("totals".to_string(), JsonValue::Object(totals));
    cx.work.write("tree_rollup.json", &format!("{}\n", tine_std::json::to_string(&JsonValue::Object(obj)))).await?;
    println!("nodes={} root_total={root_total} leaf_parent={leaf_parent}", order.len());
    Ok(())
}
