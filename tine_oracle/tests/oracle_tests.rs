use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use tine_oracle::{
    DifferentialReport, ExecutionOutcome, OracleOptions, run_differential, run_differential_sim,
    run_differential_with_options, verify_entrypoint_rejection_parity, verify_rejection_parity,
};
use tine_std::TineError;
use tine_std::host::{
    AgentReplyRule, HostCallLog, HostCallRecord, SimFixture, SimVcFixture, SimVcRepo,
};
use tine_std::json::Value as JsonValue;

#[derive(Debug, Deserialize)]
struct FixtureFile {
    #[serde(flatten)]
    sim: SimFixture,
    checker: CheckerSpec,
}

#[derive(Debug, Deserialize)]
struct CheckerSpec {
    #[serde(default)]
    stdout_contains: Vec<String>,
    #[serde(default)]
    stdout_not_contains: Vec<String>,
    #[serde(default)]
    work_files_exist: Vec<String>,
    #[serde(default)]
    work_file_contains: BTreeMap<String, serde_json::Value>,
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("fixtures")
}

fn collect_task_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .expect("read fixtures dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("task_"))
                && p.join("solution.rs").exists()
        })
        .collect();
    dirs.sort();
    dirs
}

fn assert_ok_differential(label: &str, src: &str) -> DifferentialReport {
    let report = run_differential(src, HostCallLog::default())
        .unwrap_or_else(|e| panic!("{label}: differential run failed:\n{e}"));
    assert_eq!(
        report.vm.outcome,
        ExecutionOutcome::Ok,
        "{label}: expected Ok, got {:?}",
        report.vm.outcome
    );
    assert!(report.vm.fuel_used > 0, "{label}: fuel_used must be > 0");
    report
}

fn assert_panic_differential(label: &str, src: &str, expected_substr: &str) {
    let report = run_differential(src, HostCallLog::default())
        .unwrap_or_else(|e| panic!("{label}: differential panic run failed:\n{e}"));
    match (&report.vm.outcome, &report.rustc.outcome) {
        (ExecutionOutcome::Panic(vm_msg), ExecutionOutcome::Panic(rc_msg)) => {
            assert!(
                vm_msg.contains(expected_substr),
                "{label}: VM panic `{vm_msg}` did not contain `{expected_substr}`"
            );
            assert!(
                rc_msg.contains(expected_substr),
                "{label}: rustc panic `{rc_msg}` did not contain `{expected_substr}`"
            );
        }
        other => panic!("{label}: expected Panic on both sides, got {other:?}"),
    }
}

fn assert_err_differential(label: &str, src: &str, check_err: impl FnOnce(&TineError) -> bool) {
    let report = run_differential(src, HostCallLog::default())
        .unwrap_or_else(|e| panic!("{label}: differential err run failed:\n{e}"));
    match &report.vm.outcome {
        ExecutionOutcome::Err(err) => {
            assert!(
                check_err(err),
                "{label}: unexpected TineError variant/message: {err:?}"
            );
        }
        other => panic!("{label}: expected Err(TineError), got {other:?}"),
    }
}

fn wrap_run(body: &str) -> String {
    format!(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> {{\n    let _ = cx;\n{body}\n    Ok(())\n}}\n"
    )
}

#[test]
fn targeted_arithmetic_checked_and_overflow_panics() {
    // 1. Checked / saturating / wrapping / normal signed & unsigned arithmetic
    let ok_src = wrap_run(
        r#"
    let a = 200u8.checked_add(100);
    let b = 200u8.saturating_add(100);
    let c = 200u8.wrapping_add(100);
    let d = 5u8.checked_sub(10);
    let e = (-42i64).abs();
    let f = (-17i32) / 5i32;
    let g = (-17i32) % 5i32;
    let h = 1u64 << 63;
    let k = h >> 60;
    let fl = (1.5f64 + 2.25f64) * 4.0f64 - 3.0f64 / 2.0f64;
    println!("a={a:?} b={b} c={c} d={d:?} e={e} f={f} g={g} h={h} k={k} fl={fl:.2}");
"#,
    );
    assert_ok_differential("arith_checked_and_methods", &ok_src);

    // 2..9 Overflow / div-zero / shift / negate panics
    for (idx, (name, expr, needle)) in [
        (
            "add_overflow",
            "let x: i32 = i32::MAX; let y: i32 = 1; let _ = x + y;",
            "attempt to add with overflow",
        ),
        (
            "sub_overflow",
            "let x: u32 = 0; let y: u32 = 1; let _ = x - y;",
            "attempt to subtract with overflow",
        ),
        (
            "mul_overflow",
            "let x: u8 = 200; let y: u8 = 2; let _ = x * y;",
            "attempt to multiply with overflow",
        ),
        (
            "div_zero",
            "let x: i64 = 10; let y: i64 = 0; let _ = x / y;",
            "attempt to divide by zero",
        ),
        (
            "div_overflow",
            "let x: i32 = i32::MIN; let y: i32 = -1; let _ = x / y;",
            "attempt to divide with overflow",
        ),
        (
            "rem_zero",
            "let x: i64 = 10; let y: i64 = 0; let _ = x % y;",
            "divisor of zero",
        ),
        (
            "neg_overflow",
            "let x: i64 = i64::MIN; let _ = -x;",
            "attempt to negate with overflow",
        ),
        (
            "shl_overflow",
            "let x: u32 = 1; let s: u32 = 32; let _ = x << s;",
            "attempt to shift left with overflow",
        ),
        (
            "shr_overflow",
            "let x: u32 = 8; let s: u32 = 32; let _ = x >> s;",
            "attempt to shift right with overflow",
        ),
    ]
    .iter()
    .enumerate()
    {
        let src = wrap_run(expr);
        assert_panic_differential(&format!("arith_panic_{idx}_{name}"), &src, needle);
    }
}

#[test]
fn targeted_as_casts_and_utf8_strings() {
    // 10. `as` casts
    let casts_src = wrap_run(
        r#"
    let neg: i32 = -1;
    let u8v = neg as u8;
    let u32v = neg as u32;
    let i64v = neg as i64;
    let trunc = 300u32 as u8;
    let wrap_i32 = 4294967295u32 as i32;
    let sat_pos = 1e30 as i32;
    let sat_neg = -1e30 as u32;
    let nan_val = (0.0 / 0.0) as i64;
    let b_u8 = true as u8;
    let ch = 65u8 as char;
    let ch_u32 = ch as u32;
    println!("{u8v}:{u32v}:{i64v}:{trunc}:{wrap_i32}:{sat_pos}:{sat_neg}:{nan_val}:{b_u8}:{ch}:{ch_u32}");
"#,
    );
    assert_ok_differential("as_casts", &casts_src);

    // 11. Valid UTF-8 slicing and string operations
    let str_src = wrap_run(
        r#"
    let s = "héllo🚀world";
    let slice1 = &s[0..3];
    let slice2 = &s[3..6];
    let slice3 = &s[6..10];
    let chars: Vec<char> = s.chars().collect();
    let bytes_len = s.len();
    let starts = s.starts_with("hé");
    let ends = s.ends_with("world");
    let parts: Vec<&str> = "a,b,,c".split(',').collect();
    let replaced = "foo bar foo".replace("foo", "baz");
    println!("{slice1}|{slice2}|{slice3}|{}|{bytes_len}|{starts}|{ends}|{parts:?}|{replaced}", chars.len());
"#,
    );
    assert_ok_differential("utf8_valid", &str_src);

    // 12. UTF-8 char boundary panic
    let boundary_panic = wrap_run(
        r#"
    let s = "héllo";
    let _ = &s[1..2];
"#,
    );
    assert_panic_differential("utf8_char_boundary_panic", &boundary_panic, "not a char boundary");

    // 13. String slice out of bounds panic
    let str_oob = wrap_run(
        r#"
    let s = "abc";
    let _ = &s[0..10];
"#,
    );
    assert_panic_differential("utf8_oob_panic", &str_oob, "10");
}

#[test]
fn targeted_collections_and_deterministic_hashing() {
    // 14. Vec, slices, arrays, BTreeMap, BTreeSet
    let coll_src = wrap_run(
        r#"
    let mut v = vec![5i32, 1, 4, 1, 3];
    v.push(2);
    let popped = v.pop();
    v.sort();
    v.dedup();
    let arr: [i32; 4] = [10, 20, 30, 40];
    let sl: &[i32] = &arr[1usize..3usize];

    let mut bm: BTreeMap<String, i32> = BTreeMap::new();
    bm.insert("beta".to_string(), 2);
    bm.insert("alpha".to_string(), 1);
    *bm.entry("gamma".to_string()).or_insert(0) += 7;
    bm.remove("beta");

    let mut bs: BTreeSet<i32> = BTreeSet::new();
    bs.insert(30);
    bs.insert(10);
    bs.insert(20);
    bs.remove(&10);
    println!("v={v:?} pop={popped:?} sl={sl:?} bm={bm:?} bs={bs:?}");
"#,
    );
    assert_ok_differential("vec_slice_array_btree", &coll_src);

    // 15. Vec index out of bounds panic
    let vec_oob = wrap_run(
        r#"
    let v = vec![10, 20];
    let _ = v[5];
"#,
    );
    assert_panic_differential("vec_oob_panic", &vec_oob, "index out of bounds: the len is 2 but the index is 5");

    // 16. Deterministic HashMap and HashSet iteration order across insert/update/remove/resize
    let hash_det = wrap_run(
        r#"
    let mut map: HashMap<String, i32> = HashMap::new();
    for i in 0..24 {
        map.insert(format!("k{i:02}"), i * 10);
    }
    // Update existing keys and remove some to exercise tombstones + swap_remove + rehash
    map.insert("k03".to_string(), 999);
    map.insert("k11".to_string(), -7);
    let _ = map.remove("k00");
    let _ = map.remove("k05");
    let _ = map.remove("k12");
    let _ = map.remove("k19");
    *map.entry("k05".to_string()).or_insert(55) += 5;
    map.entry("k03".to_string()).and_modify(|v| *v += 1);
    for (k, v) in &map {
        println!("M:{k}={v}");
    }

    let mut set: HashSet<i32> = HashSet::new();
    for i in 0..20 {
        set.insert(i * 3);
    }
    set.remove(&6);
    set.remove(&21);
    set.remove(&45);
    set.insert(6);
    set.insert(100);
    for val in &set {
        println!("S:{val}");
    }
"#,
    );
    assert_ok_differential("deterministic_hashmap_hashset_iteration", &hash_det);
}

#[test]
fn targeted_types_derives_traits_and_patterns() {
    // 17. Structs, tuple structs, unit structs, enums with data, nested match w/ guards, Or, @
    let adt_src = r#"
use tine_std::prelude::*;

struct Marker;
struct Wrapper(i32, String);
struct Node {
    label: String,
    val: i32,
}

enum Expr {
    Empty,
    Num(i32),
    Pair { left: i32, right: i32 },
    Wrapped(Wrapper),
}

fn describe(e: &Expr) -> String {
    match e {
        Expr::Empty => "empty".to_string(),
        Expr::Num(n @ 1..=5) | Expr::Num(n @ 10..=12) if *n % 2 == 0 => format!("even_band:{n}"),
        Expr::Num(n) => format!("num:{n}"),
        Expr::Pair { left: a @ 1..=10, right: b } if *b > *a => format!("asc:{a}:{b}"),
        Expr::Pair { left, right } => format!("pair:{left}:{right}"),
        Expr::Wrapped(Wrapper(code, text)) => format!("wrap:{code}:{text}"),
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let _m = Marker;
    let n = Node { label: "ok".to_string(), val: 9 };
    let items = vec![
        Expr::Empty,
        Expr::Num(4),
        Expr::Num(3),
        Expr::Num(12),
        Expr::Pair { left: 3, right: 8 },
        Expr::Pair { left: 9, right: 2 },
        Expr::Wrapped(Wrapper(n.val, n.label)),
    ];
    for it in &items {
        println!("{}", describe(it));
    }
    let _ = cx;
    Ok(())
}
"#;
    assert_ok_differential("structs_enums_nested_match", adt_src);

    // 18. #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
    let derive_src = r#"
use tine_std::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct Record {
    tier: u8,
    name: String,
    active: bool,
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let d = Record::default();
    let r1 = Record { tier: 2, name: "alpha".to_string(), active: true };
    let r2 = r1.clone();
    assert_eq!(r1, r2);
    assert!(d < r1);

    let mut ordered: BTreeSet<Record> = BTreeSet::new();
    ordered.insert(r1.clone());
    ordered.insert(d.clone());
    ordered.insert(Record { tier: 1, name: "zeta".to_string(), active: false });

    let mut hashed: HashMap<Record, i32> = HashMap::new();
    hashed.insert(r1.clone(), 100);
    hashed.insert(d.clone(), 200);

    for item in &ordered {
        println!("ORD:{item:?} H={:?}", hashed.get(item));
    }
    Ok(())
}
"#;
    assert_ok_differential("derives_all_8_traits", derive_src);

    // 19. User traits with default methods + Box<dyn Trait> dynamic dispatch
    let trait_src = r#"
use tine_std::prelude::*;

trait Scorer {
    fn tag(&self) -> &str;
    fn base_score(&self) -> i32;
    fn default_bonus(&self) -> i32 {
        10
    }
}

struct FastScorer {
    label: String,
    pts: i32,
}

impl Scorer for FastScorer {
    fn tag(&self) -> &str {
        &self.label
    }
    fn base_score(&self) -> i32 {
        self.pts
    }
}

struct CustomScorer;

impl Scorer for CustomScorer {
    fn tag(&self) -> &str {
        "custom"
    }
    fn base_score(&self) -> i32 {
        5
    }
    fn default_bonus(&self) -> i32 {
        100
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let scorers: Vec<Box<dyn Scorer>> = vec![
        Box::new(FastScorer { label: "fast".to_string(), pts: 7 }),
        Box::new(CustomScorer),
    ];
    for s in &scorers {
        println!("{}:{}:{}", s.tag(), s.base_score(), s.default_bonus());
    }
    Ok(())
}
"#;
    assert_ok_differential("user_traits_default_and_box_dyn", trait_src);
}

#[test]
fn targeted_closures_and_all_iterator_adapters() {
    // 20. Closures (Fn, FnMut, FnOnce) and captures (&, &mut, move)
    let closures_src = r#"
use tine_std::prelude::*;

fn apply_fn<F: Fn(i32) -> i32>(x: i32, f: F) -> i32 {
    f(x) + f(x + 1)
}

fn apply_fn_mut<F: FnMut(i32)>(items: &[i32], mut f: F) {
    for x in items {
        f(*x);
    }
}

fn apply_fn_once<F: FnOnce() -> String>(f: F) -> String {
    f()
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let bias = 10i32;
    let fn_res = apply_fn(5, |v| v * 2 + bias);

    let mut acc = 0i32;
    let vals = vec![1, 2, 3, 4];
    apply_fn_mut(&vals, |v| {
        acc += v * 2;
    });

    let owned = String::from("moved-payload");
    let once_res = apply_fn_once(move || format!("{owned}:{fn_res}:{acc}"));
    println!("{once_res}");
    Ok(())
}
"#;
    assert_ok_differential("closures_fn_fnmut_fnonce", closures_src);

    // 21. Iterator adapters part 1: map, filter, filter_map, flat_map, enumerate, zip, chain, take, skip, rev, peekable, collect
    let iter1_src = wrap_run(
        r#"
    let base = vec![1i32, 2, 3, 4, 5, 6];
    let mapped: Vec<i32> = base
        .iter()
        .copied()
        .filter(|x| *x % 2 == 0)
        .map(|x| x * 10)
        .collect();

    let fm: Vec<i32> = vec!["10", "bad", "25", "x"]
        .into_iter()
        .filter_map(|s| s.parse::<i32>().ok())
        .collect();

    let flat: Vec<i32> = vec![1, 3]
        .into_iter()
        .flat_map(|n| vec![n, n + 1])
        .collect();

    let chained: Vec<(usize, i32)> = vec![100, 200]
        .into_iter()
        .chain(vec![300, 400, 500].into_iter())
        .skip(1)
        .take(3)
        .enumerate()
        .collect();

    let reversed: Vec<i32> = vec![10, 20, 30].into_iter().rev().collect();

    let zipped: Vec<(i32, &str)> = vec![1, 2, 3]
        .into_iter()
        .zip(vec!["a", "b"].into_iter())
        .collect();

    let mut pk = vec![7, 8, 9].into_iter().peekable();
    let p1 = pk.peek().copied();
    let n1 = pk.next();
    let p2 = pk.peek().copied();
    let rest: Vec<i32> = pk.collect();

    println!("mapped={mapped:?} fm={fm:?} flat={flat:?} chained={chained:?} rev={reversed:?} zipped={zipped:?} p1={p1:?} n1={n1:?} p2={p2:?} rest={rest:?}");
"#,
    );
    assert_ok_differential("iterators_transform_adapters", &iter1_src);

    // 22. Iterator adapters part 2: fold, sum, count, min, max, min_by_key, max_by_key, any, all, find, position
    let iter2_src = wrap_run(
        r#"
    let nums = vec![5i32, -2, 9, 1, 4];
    let folded = nums.iter().copied().fold(100i32, |acc, x| acc + x);
    let summed: i32 = nums.iter().copied().sum();
    let cnt = nums.iter().filter(|x| **x > 2).count();
    let mn = nums.iter().copied().min();
    let mx = nums.iter().copied().max();
    let empty: Vec<i32> = Vec::new();
    let empty_min = empty.iter().copied().min();

    let words = vec!["pear", "fig", "banana", "kiwi"];
    let min_k = words.iter().copied().min_by_key(|w| w.len());
    let max_k = words.iter().copied().max_by_key(|w| w.len());

    let has_neg = nums.iter().any(|x| *x < 0);
    let all_lt_10 = nums.iter().all(|x| *x < 10);
    let found = nums.iter().copied().find(|x| *x > 6);
    let not_found = nums.iter().copied().find(|x| *x > 100);
    let pos = nums.iter().position(|x| *x == 1);
    let no_pos = nums.iter().position(|x| *x == 999);

    println!("fold={folded} sum={summed} cnt={cnt} mn={mn:?} mx={mx:?} empty={empty_min:?} mink={min_k:?} maxk={max_k:?} any={has_neg} all={all_lt_10} found={found:?} nf={not_found:?} pos={pos:?} np={no_pos:?}");
"#,
    );
    assert_ok_differential("iterators_consumers", &iter2_src);
}

#[test]
fn targeted_control_flow_and_try_operator() {
    // 23. if let, while let, let ... else, labelled break 'lbl val, ? on Option & Result
    let cf_src = r#"
use tine_std::prelude::*;

fn lookup_sum(a: Option<i32>, b: Option<i32>) -> Option<i32> {
    let x = a?;
    let y = b?;
    Some(x + y)
}

fn parse_pair(raw: &str) -> Result<(i32, i32)> {
    let Some((l, r)) = raw.split_once(':') else {
        return Err(TineError::InvalidInput("missing colon".to_string()));
    };
    let lv = l.parse::<i32>().map_err(|_| TineError::InvalidInput("bad left".to_string()))?;
    let rv = r.parse::<i32>().map_err(|_| TineError::InvalidInput("bad right".to_string()))?;
    Ok((lv, rv))
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let mut stack = vec![1, 2, 3];
    let mut popped = Vec::new();
    while let Some(top) = stack.pop() {
        if let 2 = top {
            popped.push(top * 10);
        } else {
            popped.push(top);
        }
    }

    let found = 'outer: {
        let mut r = 0;
        for i in 1..=5 {
            for j in 1..=5 {
                if i * j == 12 {
                    break 'outer i * 100 + j;
                }
                r += 1;
            }
        }
        r
    };

    let opt1 = lookup_sum(Some(10), Some(32));
    let opt2 = lookup_sum(Some(10), None);
    let pair = parse_pair("12:34")?;
    println!("popped={popped:?} found={found} opt1={opt1:?} opt2={opt2:?} pair={pair:?}");
    Ok(())
}
"#;
    assert_ok_differential("control_flow_and_try_ok", cf_src);

    // 24. Returning Err(TineError) via ?
    let cf_err = r#"
use tine_std::prelude::*;

fn fail_now() -> Result<i32> {
    Err(TineError::InvalidInput("bad input payload".to_string()))
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    println!("before error");
    eprintln!("stderr note before error");
    let _ = fail_now()?;
    println!("unreachable");
    Ok(())
}
"#;
    assert_err_differential("control_flow_try_err", cf_err, |e| {
        e == &TineError::InvalidInput("bad input payload".to_string())
    });
}

#[test]
fn targeted_tine_std_modules_and_errors() {
    // 25. tine_std::json & Err(TineError::Json)
    let json_src = wrap_run(
        r##"
    let val = tine_std::json::parse(r#"{"z": 1, "a": [true, "hi", 2.5]}"#)?;
    let compact = tine_std::json::to_string(&val);
    let pretty = tine_std::json::to_string_pretty(&val);
    let mut map: BTreeMap<String, i64> = BTreeMap::new();
    map.insert("x".to_string(), 7);
    map.insert("y".to_string(), 9);
    let j = to_json(&map);
    let back: BTreeMap<String, i64> = from_json(&j)?;
    let s = to_json_string(&back);
    let back2: BTreeMap<String, i64> = from_json_str(&s)?;
    println!("compact={compact}\npretty={pretty}\nback={back2:?}");
"##,
    );
    assert_ok_differential("tine_std_json", &json_src);

    let json_err = wrap_run(
        r#"
    let _ = tine_std::json::parse("{not_json")?;
"#,
    );
    assert_err_differential("tine_std_json_err", &json_err, |e| {
        matches!(e, TineError::Json(_))
    });

    // 26. tine_std regex, diff, path, csv, hash
    let std_src = wrap_run(
        r#"
    let re = Regex::new(r"([a-z]+)-(\d+)")?;
    let m_ok = re.is_match("item-42");
    let caps = re.captures("id: item-42!").expect("caps");
    let g0 = caps.as_str(0).unwrap_or("");
    let g1 = caps.as_str(1).unwrap_or("");
    let g2 = caps.as_str(2).unwrap_or("");
    let rep = re.replace_all("a-1 b-2", "$1=$2");
    let spl = re.split("x;a-1;y");

    let old = "line1\nline2\nline3\n";
    let new = "line1\nchanged\nline3\nline4\n";
    let dl = tine_std::diff::diff_lines(old, new);
    let udiff = tine_std::diff::unified_diff(old, new, "a.txt", "b.txt");
    let patched = tine_std::diff::apply_patch(old, &udiff)?;
    assert_eq!(patched, new);

    let np = tine_std::path::normalize("./src//sub/../lib.rs")?;
    let jp = tine_std::path::join("src", "mod/a.rs")?;
    let par = tine_std::path::parent(&jp);
    let fname = tine_std::path::file_name(&jp);
    let fstem = tine_std::path::file_stem(&jp);
    let fext = tine_std::path::extension(&jp);
    let gm = tine_std::path::glob_match("src/**/*.rs", &jp)?;

    let csv_raw = "k,v\na,1\nb,2\n";
    let rows = tine_std::csv::parse(csv_raw)?;
    let hdr = tine_std::csv::parse_with_headers(csv_raw)?;
    let csv_out = tine_std::csv::to_csv(&rows)?;

    let s256 = tine_std::hash::sha256_str("tine");
    let b3 = tine_std::hash::blake3_str("tine");
    let b3_bytes = tine_std::hash::blake3(b"tine");

    println!("re={m_ok}:{g0}:{g1}:{g2}:{rep}:{spl:?}");
    println!("diff_len={} udiff_len={}", dl.len(), udiff.len());
    println!("path={np}|{jp}|{par:?}|{fname:?}|{fstem:?}|{fext:?}|{gm}");
    println!("csv={hdr:?}|{}", csv_out.trim());
    println!("hash={s256}|{b3}|{b3_bytes}");
"#,
    );
    assert_ok_differential("tine_std_regex_diff_path_csv_hash", &std_src);

    // 27. Invalid regex returns Err(TineError::Regex)
    let regex_err = wrap_run(
        r#"
    let _ = Regex::new("[unclosed")?;
"#,
    );
    assert_err_differential("tine_std_regex_err", &regex_err, |e| {
        matches!(e, TineError::Regex(_))
    });
}

#[test]
fn targeted_all_14_builtin_macros() {
    // 28. All non-panicking macros: println!, eprintln!, print!, format!, write!, writeln!, vec!, assert!, assert_eq!, assert_ne!, matches!
    let macros_ok = wrap_run(
        r#"
    let mut buf = String::new();
    let _ = write!(&mut buf, "hello {}", "tine");
    let _ = writeln!(&mut buf, " #{}", 1);
    let f = format!("buf={buf:?}");
    let v = vec![10, 20, 30];
    assert!(v.len() == 3);
    assert!(v[0] == 10, "check {}", 0);
    assert_eq!(v[1], 20);
    assert_ne!(v[2], 99);
    let is_ok = matches!(Some(42), Some(x) if x > 40);
    print!("P:{is_ok}:");
    println!("{f}");
    eprintln!("E:warn:{}", v.len());
"#,
    );
    let rep = assert_ok_differential("macros_non_panicking", &macros_ok);
    assert!(rep.vm.stderr.contains("E:warn:3\n"));

    // 29..35 Panicking macros: assert!, assert!(msg), assert_eq!, assert_ne!, panic!, unreachable!, todo!
    assert_panic_differential(
        "macro_panic_assert",
        &wrap_run("assert!(1 == 2);"),
        "assertion failed",
    );
    assert_panic_differential(
        "macro_panic_assert_custom",
        &wrap_run(r#"assert!(1 == 2, "bad val {}", 7);"#),
        "bad val 7",
    );
    assert_panic_differential(
        "macro_panic_assert_eq",
        &wrap_run("assert_eq!(10, 20);"),
        "assertion `left == right` failed",
    );
    assert_panic_differential(
        "macro_panic_assert_ne",
        &wrap_run("assert_ne!(5, 5);"),
        "assertion `left != right` failed",
    );
    assert_panic_differential(
        "macro_panic_explicit_with_stdout_stderr",
        &wrap_run(
            r#"
    print!("partial-stdout");
    eprintln!("diag-before-panic");
    panic!("boom {}", 99);
"#,
        ),
        "boom 99",
    );
    assert_panic_differential(
        "macro_panic_unreachable",
        &wrap_run(r#"unreachable!("bad state");"#),
        "internal error: entered unreachable code: bad state",
    );
    assert_panic_differential(
        "macro_panic_todo",
        &wrap_run(r#"todo!("implement later");"#),
        "not yet implemented: implement later",
    );
}

#[test]
fn targeted_host_call_log_replay_and_allow_exec() {
    // 36. Replay differential test exercising clock, rand.u64, rand.shuffle, transcript, agents, repo, and denied exec
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let exec_err = cx.exec.run("echo hi", 5).await;
    assert!(exec_err.is_err());

    let txt = cx.repo.read_to_string("notes.txt").await?;
    let t = cx.clock.now().await?;
    let r = cx.rand.u64().await?;
    let mut items = vec![10i64, 20, 30];
    cx.rand.shuffle(&mut items).await?;
    let cur = cx.transcript.read().await?;
    let accepted = cx.transcript.propose("{\"v\":2}".to_string()).await?;
    let h = cx.agents.spawn(Task::new("check")).await?;
    cx.agents.send(&h, "go".to_string()).await?;
    let rep = cx.agents.wait(&h).await?;

    println!("{txt}|{t}|{r}|{items:?}|{cur}|{accepted}|{}", rep.summary());
    Ok(())
}
"#;

    let mut read_args = BTreeMap::new();
    read_args.insert("path".to_string(), JsonValue::String("notes.txt".into()));
    read_args.insert("root".to_string(), JsonValue::String(".".into()));

    let mut rand_args_1 = BTreeMap::new();
    rand_args_1.insert("high".to_string(), JsonValue::String("3".into()));
    rand_args_1.insert("low".to_string(), JsonValue::String("0".into()));

    let mut rand_args_2 = BTreeMap::new();
    rand_args_2.insert("high".to_string(), JsonValue::String("2".into()));
    rand_args_2.insert("low".to_string(), JsonValue::String("0".into()));

    let mut prop_args = BTreeMap::new();
    prop_args.insert("new_json".to_string(), JsonValue::String("{\"v\":2}".into()));

    let mut spawn_args = BTreeMap::new();
    spawn_args.insert("grants".to_string(), JsonValue::Array(Vec::new()));
    spawn_args.insert("prompt".to_string(), JsonValue::String("check".into()));

    let mut spawn_ret = BTreeMap::new();
    spawn_ret.insert("id".to_string(), JsonValue::String("agent-1".into()));

    let mut send_args = BTreeMap::new();
    send_args.insert("id".to_string(), JsonValue::String("agent-1".into()));
    send_args.insert("message".to_string(), JsonValue::String("go".into()));

    let mut wait_args = BTreeMap::new();
    wait_args.insert("id".to_string(), JsonValue::String("agent-1".into()));

    let mut wait_ret = BTreeMap::new();
    wait_ret.insert("data".to_string(), JsonValue::Null);
    wait_ret.insert("found".to_string(), JsonValue::Bool(true));
    wait_ret.insert("ok".to_string(), JsonValue::Bool(true));
    wait_ret.insert("status".to_string(), JsonValue::String("ok".into()));
    wait_ret.insert("summary".to_string(), JsonValue::String("done".into()));
    wait_ret.insert("text".to_string(), JsonValue::String("all clear".into()));

    let log = HostCallLog {
        records: vec![
            HostCallRecord {
                capability: "repo".into(),
                method: "read_to_string".into(),
                args: JsonValue::Object(read_args),
                result: Ok(JsonValue::String("hello-repo".into())),
            },
            HostCallRecord {
                capability: "clock".into(),
                method: "now".into(),
                args: JsonValue::Object(BTreeMap::new()),
                result: Ok(JsonValue::Int(1_700_000_000_001)),
            },
            HostCallRecord {
                capability: "rand".into(),
                method: "u64".into(),
                args: JsonValue::Object(BTreeMap::new()),
                result: Ok(JsonValue::String("123456789".into())),
            },
            HostCallRecord {
                capability: "rand".into(),
                method: "range".into(),
                args: JsonValue::Object(rand_args_1),
                result: Ok(JsonValue::String("0".into())),
            },
            HostCallRecord {
                capability: "rand".into(),
                method: "range".into(),
                args: JsonValue::Object(rand_args_2),
                result: Ok(JsonValue::String("1".into())),
            },
            HostCallRecord {
                capability: "transcript".into(),
                method: "read".into(),
                args: JsonValue::Object(BTreeMap::new()),
                result: Ok(JsonValue::String("{\"v\":1}".into())),
            },
            HostCallRecord {
                capability: "transcript".into(),
                method: "propose".into(),
                args: JsonValue::Object(prop_args),
                result: Ok(JsonValue::Bool(true)),
            },
            HostCallRecord {
                capability: "agents".into(),
                method: "spawn".into(),
                args: JsonValue::Object(spawn_args),
                result: Ok(JsonValue::Object(spawn_ret)),
            },
            HostCallRecord {
                capability: "agents".into(),
                method: "send".into(),
                args: JsonValue::Object(send_args),
                result: Ok(JsonValue::Null),
            },
            HostCallRecord {
                capability: "agents".into(),
                method: "wait".into(),
                args: JsonValue::Object(wait_args),
                result: Ok(JsonValue::Object(wait_ret)),
            },
        ],
    };

    let report = run_differential_with_options(
        src,
        log.clone(),
        OracleOptions {
            allow_exec: false,
            ..OracleOptions::default()
        },
    )
    .expect("host replay differential parity");
    assert_eq!(report.vm.host_log, log);
    assert_eq!(
        report.vm.stdout,
        "hello-repo|1700000000001|123456789|[30, 20, 10]|{\"v\":1}|true|done\n"
    );
}

fn verify_fixture_range(start: usize, end: usize) {
    let root = fixtures_dir();
    let dirs = collect_task_dirs(&root);
    assert_eq!(dirs.len(), 55, "expected 55 fixtures in {root:?}");

    for dir in &dirs[start..end] {
        let name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<unknown>");
        let fixture_raw = fs::read_to_string(dir.join("fixture.json"))
            .unwrap_or_else(|e| panic!("{name}: read fixture.json: {e}"));
        let manifest: FixtureFile = serde_json::from_str(&fixture_raw)
            .unwrap_or_else(|e| panic!("{name}: parse fixture.json: {e}"));
        let src = fs::read_to_string(dir.join("solution.rs"))
            .unwrap_or_else(|e| panic!("{name}: read solution.rs: {e}"));

        let report = run_differential_sim(&src, &dir.join("repo"), manifest.sim)
            .unwrap_or_else(|e| panic!("{name}: differential oracle failed:\n{e}"));

        assert_eq!(
            report.vm.outcome,
            ExecutionOutcome::Ok,
            "{name}: expected Ok(()), got {:?}",
            report.vm.outcome
        );
        assert!(report.vm.fuel_used > 0, "{name}: fuel_used must be > 0");
        assert!(report.vm.peak_memory > 0, "{name}: peak_memory must be > 0");
        assert!(!report.vm.host_log.records.is_empty(), "{name}: expected non-empty host log");

        for needle in &manifest.checker.stdout_contains {
            assert!(
                report.vm.stdout.contains(needle),
                "{name}: stdout missing `{needle}`\nstdout:\n{}",
                report.vm.stdout
            );
        }
        for forbidden in &manifest.checker.stdout_not_contains {
            assert!(
                !report.vm.stdout.contains(forbidden),
                "{name}: stdout contained `{forbidden}`\nstdout:\n{}",
                report.vm.stdout
            );
        }
        for rel_file in &manifest.checker.work_files_exist {
            assert!(
                report.work_files.contains_key(rel_file),
                "{name}: missing work file `{rel_file}` (have {:?})",
                report.work_files.keys().collect::<Vec<_>>()
            );
        }
        for (rel_file, expected) in &manifest.checker.work_file_contains {
            let bytes = report
                .work_files
                .get(rel_file)
                .unwrap_or_else(|| panic!("{name}: missing work file `{rel_file}`"));
            let contents = String::from_utf8_lossy(bytes);
            match expected {
                serde_json::Value::String(s) => assert!(
                    contents.contains(s),
                    "{name}: `{rel_file}` missing `{s}`\ncontents:\n{contents}"
                ),
                serde_json::Value::Array(arr) => {
                    for item in arr {
                        let s = item.as_str().expect("string in work_file_contains array");
                        assert!(
                            contents.contains(s),
                            "{name}: `{rel_file}` missing `{s}`\ncontents:\n{contents}"
                        );
                    }
                }
                other => panic!("{name}: unexpected work_file_contains schema {other:?}"),
            }
        }
    }
}

#[test]
fn fixtures_01_to_12_fanout_audit_differential() {
    verify_fixture_range(0, 12);
}

#[test]
fn fixtures_13_to_24_triage_differential() {
    verify_fixture_range(12, 24);
}

#[test]
fn fixtures_25_to_36_collect_summarize_differential() {
    verify_fixture_range(24, 36);
}

#[test]
fn fixtures_37_to_44_coordination_differential() {
    verify_fixture_range(36, 44);
}

#[test]
fn fixtures_45_to_50_pure_compute_differential() {
    verify_fixture_range(44, 50);
}

#[test]
fn fixtures_51_to_55_new_features_differential() {
    verify_fixture_range(50, 55);
}

#[test]
fn rejection_parity_rustc_invalid_programs_rejected_by_tine_check() {
    let invalid_snippets = [
        // Type mismatch in let binding
        "pub fn bad() { let x: i32 = \"hello\"; let _ = x; }",
        // Return type mismatch
        "pub fn bad() -> i32 { true }",
        // Non-exhaustive match
        "pub enum E { A, B } pub fn bad(e: E) -> i32 { match e { E::A => 1 } }",
        // Use after move
        "fn take(s: String) { let _ = s; } pub fn bad() { let s = String::from(\"x\"); take(s); let _ = s.len(); }",
        // Simultaneous mutable and immutable borrow
        "pub fn bad() { let mut v = vec![1, 2]; let r = &v[0]; v.push(3); let _ = *r; }",
        // Mutating immutable binding
        "pub fn bad() { let x = 5; x = 6; let _ = x; }",
        // Unresolved identifier
        "pub fn bad() -> i32 { nonexistent_var }",
        // Wrong function arity
        "fn add(a: i32, b: i32) -> i32 { a + b } pub fn bad() -> i32 { add(1) }",
        // Question mark in non-Result/Option function
        "use tine_std::prelude::*; pub fn bad() -> i32 { let r: Result<i32> = Ok(1); let v = r?; v }",
        // Syntax error (unclosed paren)
        "pub fn bad( { let x = 1; }",
        // Unknown struct field
        "pub struct S { pub a: i32 } pub fn bad(s: S) -> i32 { s.missing }",
        // Calling non-existent method
        "pub fn bad() { let x = 5i32; let _ = x.no_such_method(); }",
    ];

    for (idx, src) in invalid_snippets.iter().enumerate() {
        let rep = verify_rejection_parity(src)
            .unwrap_or_else(|e| panic!("rejection parity #{idx} failed:\n{e}\nsrc:\n{src}"));
        assert!(!rep.rustc_stderr.is_empty(), "expected rustc stderr for #{idx}");
        assert!(!rep.tine_diagnostics.is_empty(), "expected tine diagnostics for #{idx}");
    }

    // Also test entrypoint-level rejection parity (missing/wrong signature run)
    let bad_entry = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> i32 {
    let _ = cx;
    42
}
"#;
    let rep = verify_entrypoint_rejection_parity(bad_entry)
        .expect("entrypoint rejection parity should reject bad run return type");
    assert!(!rep.tine_diagnostics.is_empty());
}

#[test]
fn targeted_cx_vc_differential_parity() {
    let tmp = tempfile::TempDir::new().unwrap();
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let ro_repo = cx.vc.repo("billing").await?.read_only();
    let ro_tree = ro_repo.at("main@tip").await?;
    let hits = ro_tree.search(r"execute\(.*format!", None).await?;
    let mut grants_n = 0usize;
    let mut handles = Vec::new();
    for h in &hits {
        let dir = h.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let grant = ro_tree.subdir(dir).await?.read_only();
        let task = Task::new(format!("audit {}:{}", h.path, h.line_no))
            .budget_microusd(100_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
        grants_n += 1;
    }
    let reports = join_all(handles).await;
    let ro_commit_denied = matches!(
        ro_tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-ro".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: "src/db/query.rs".to_string(), content: Some(b"x".to_vec()) }],
            description: "should fail".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );

    let rw_tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let sub = rw_tree.subdir("src/db").await?;
    let bytes = sub.read("query.rs").await?;
    let entries = sub.list("").await?;
    let meta = sub.stat("query.rs").await?;
    let diff = rw_tree.diff("main@1", "main@tip").await?;
    let log = rw_tree.log(Some("src/db/query.rs"), 5).await?;
    let blame = rw_tree.blame("src/db/query.rs").await?;
    let findings = rw_tree.findings("chg-1").await?;
    let acl_err = matches!(
        rw_tree.read("src/secret/key.txt").await,
        Err(TineError::PermissionDenied(_))
    );
    let protected_err = matches!(
        rw_tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: ".wot/rules".to_string(), content: Some(b"no".to_vec()) }],
            description: "protected".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );
    let rev_ref = rw_tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "chg-1".to_string(),
        expected_change_rev: "rev:0".to_string(),
        edits: vec![VcEdit { path: "src/db/query.rs".to_string(), content: Some(b"execute_safe()".to_vec()) }],
        description: "safe query".to_string(),
    }).await?;
    let cas_err = matches!(
        rw_tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "rev:stale".to_string(),
            edits: vec![VcEdit { path: "src/db/query.rs".to_string(), content: Some(b"other".to_vec()) }],
            description: "stale cas".to_string(),
        }).await,
        Err(TineError::Conflict(_))
    );
    let st = rw_tree.status("chg-1").await?;
    let chk = rw_tree.check("chg-1", true).await?;
    let sub_st = rw_tree.submit(&rev_ref.change_id, &rev_ref.rev_id, false).await?;

    println!(
        "grants={};rep={};ro={};len={};entries={};kind={};diff={};log={};blame={};find={};acl={};prot={};cas={};st={};chk={};sub={}:{:?}",
        grants_n,
        reports.iter().filter(|r| matches!(r, Ok(x) if x.found())).count(),
        ro_commit_denied,
        bytes.len(),
        entries.len(),
        meta.kind,
        diff.contains("execute_safe") || diff.contains("format!"),
        log.len(),
        blame.len(),
        findings.len(),
        acl_err,
        protected_err,
        cas_err,
        st.status,
        chk.passed,
        sub_st.state,
        sub_st.main_seq
    );
    Ok(())
}
"#;

    let mut rev1 = BTreeMap::new();
    rev1.insert("src/db/query.rs".to_string(), "db.execute(q)\n".to_string());
    let mut tip = BTreeMap::new();
    tip.insert(
        "src/db/query.rs".to_string(),
        "db.execute(format!(\"SELECT *\", id))\n".to_string(),
    );
    tip.insert(
        "src/secret/key.txt".to_string(),
        "top-secret\n".to_string(),
    );

    let mut revisions = BTreeMap::new();
    revisions.insert("main@1".to_string(), rev1);
    revisions.insert("main@tip".to_string(), tip);

    let mut blame = BTreeMap::new();
    blame.insert(
        "src/db/query.rs".to_string(),
        vec![tine_std::cx::BlameLine {
            line_no: 1,
            main_seq: 2,
            rev: "rev:2".to_string(),
            by: "alice".to_string(),
        }],
    );
    let mut findings = BTreeMap::new();
    findings.insert(
        "chg-1".to_string(),
        vec![tine_std::cx::Diagnostic {
            path: "src/db/query.rs".to_string(),
            start_line: 1,
            end_line: 1,
            severity: "high".to_string(),
            rule_id: "SQLI01".to_string(),
            message: "unsanitized format!".to_string(),
        }],
    );
    let mut statuses = BTreeMap::new();
    statuses.insert(
        "chg-1".to_string(),
        tine_std::cx::ChangeStatus {
            status: "open".to_string(),
            rev_id: "rev:0".to_string(),
            conflicts: vec![],
        },
    );
    let mut checks = BTreeMap::new();
    checks.insert(
        "chg-1".to_string(),
        tine_std::cx::CheckRun {
            passed: true,
            action_result_ids: vec!["chk-1".to_string()],
        },
    );
    let mut submits = BTreeMap::new();
    submits.insert(
        "chg-1".to_string(),
        tine_std::cx::SubmitStatus {
            state: "landed".to_string(),
            main_seq: Some(77),
        },
    );

    let mut vc_repos = BTreeMap::new();
    vc_repos.insert(
        "billing".to_string(),
        SimVcRepo {
            revisions,
            log: vec![tine_std::cx::LogEntry {
                seq: 2,
                rev: "rev:2".to_string(),
                by: "alice".to_string(),
                desc: "add query".to_string(),
                ts: 1_700_000_000,
            }],
            blame,
            findings,
            statuses,
            checks,
            submits,
            deny_paths: vec!["src/secret".to_string()],
        },
    );

    let fixture = SimFixture {
        agents: vec![AgentReplyRule {
            prompt_contains: "audit".to_string(),
            found: true,
            summary: "confirmed".to_string(),
            text: "ok".to_string(),
            status: "ok".to_string(),
            ok: true,
            data: JsonValue::Null,
        }],
        vc: SimVcFixture { repos: vc_repos },
        ..SimFixture::default()
    };

    let report = run_differential_sim(src, tmp.path(), fixture)
        .expect("cx.vc differential parity must succeed");
    assert_eq!(report.vm.outcome, ExecutionOutcome::Ok);
    assert_eq!(
        report.vm.stdout,
        "grants=1;rep=1;ro=true;len=36;entries=1;kind=file;diff=true;log=1;blame=1;find=1;acl=true;prot=true;cas=true;st=open;chk=true;sub=landed:Some(77)\n"
    );
}

#[test]
fn allowed_derives_all_compile_under_rustc() {
    for &derive_name in tine_check::lint::ALLOWED_DERIVES {
        let derive_list = match derive_name {
            "Copy" => "Copy, Clone".to_string(),
            "Eq" => "PartialEq, Eq".to_string(),
            "PartialOrd" => "PartialEq, PartialOrd".to_string(),
            "Ord" => "PartialEq, Eq, PartialOrd, Ord".to_string(),
            other => other.to_string(),
        };
        let enum_section = if derive_name == "Default" {
            String::new()
        } else {
            format!(
                "#[derive({derive_list})]\nenum Color {{\n    Red,\n    Green,\n}}\n"
            )
        };
        let enum_bind = if derive_name == "Default" {
            ""
        } else {
            "    let _c = Color::Red;\n"
        };
        let src = format!(
            r#"use tine_std::prelude::*;

#[derive({derive_list})]
struct Pair {{
    x: i32,
    y: i32,
}}

{enum_section}
pub async fn run(_cx: Cx) -> Result<()> {{
    let _p = Pair {{ x: 1, y: 2 }};
{enum_bind}    println!("derived={derive_name}");
    Ok(())
}}
"#
        );
        let report = run_differential(&src, HostCallLog::default())
            .unwrap_or_else(|e| panic!("ALLOWED_DERIVES entry `{derive_name}` failed oracle: {e}"));
        assert_eq!(report.vm.outcome, ExecutionOutcome::Ok);
        assert_eq!(report.vm.stdout, format!("derived={derive_name}\n"));
    }
}

#[test]
fn derive_display_rejected_parity() {
    let src = r#"
use tine_std::prelude::*;

#[derive(Debug, Display)]
enum Color { Red, Green }

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", Color::Red);
    Ok(())
}
"#;
    let rep = verify_entrypoint_rejection_parity(src)
        .expect("rustc and tine_check must both reject #[derive(Display)]");
    assert!(
        rep.tine_diagnostics.iter().any(|d| d.code == "T0009"),
        "expected T0009 in diagnostics: {:?}",
        rep.tine_diagnostics
    );
}

#[test]
fn b3_harmless_attributes_accepted_with_rustc_parity() {
    let src = r#"
#![allow(dead_code)]
#![doc = "Crate-level doc attribute"]
use tine_std::prelude::*;

#[doc = "Custom struct documentation"]
/// Line doc comment on struct
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[rustfmt::skip]
struct Packet {
    #[doc = "Field doc"]
    kind: u32,
}

#[allow(clippy::needless_return)]
#[warn(unused_variables)]
#[expect(unused_variables)]
#[must_use]
#[inline(always)]
fn add_fast(a: i32, b: i32) -> i32 {
    let temp = 999;
    return a + b;
}

#[inline]
#[inline(never)]
#[cold]
fn slow_branch(flag: bool) -> String {
    if flag { "cold".to_string() } else { "warm".to_string() }
}

pub async fn run(_cx: Cx) -> Result<()> {
    let p = Packet { kind: 7 };
    let v = add_fast(20, 22);
    let tag = slow_branch(p.kind > 0);
    println!("p={:?};v={v};tag={tag}", p);
    Ok(())
}
"#;
    let rep = run_differential(src, HostCallLog::default())
        .expect("B3 harmless attributes must behave identically under VM and rustc");
    assert_eq!(rep.vm.outcome, ExecutionOutcome::Ok);
    assert_eq!(rep.vm.stdout, "p=Packet { kind: 7 };v=42;tag=cold\n");
}

#[test]
fn b1_missing_number_types_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::collections::BTreeMap;

pub async fn run(_cx: Cx) -> Result<()> {
    // Literals, MIN/MAX/BITS, arithmetic, bitwise, shifts
    let a8: i8 = -128i8;
    let b8: i8 = 127;
    let c16: i16 = -32768;
    let u16v: u16 = 65535;
    let i128v: i128 = -170141183460469231731687303715884105728;
    let u128v: u128 = 340282366920938463463374607431768211455;
    let iszv: isize = -42isize;

    println!(
        "bounds={}|{}|{}|{}|{}|{}|{}",
        i8::BITS, i16::BITS, u16::BITS, i128::BITS, u128::BITS, isize::BITS, f32::MIN_POSITIVE
    );
    println!(
        "minmax={}|{}|{}|{}|{}|{}",
        a8 == i8::MIN, b8 == i8::MAX, c16 == i16::MIN, u16v == u16::MAX, i128v == i128::MIN, u128v == u128::MAX
    );

    // Arithmetic & bit methods
    let sum16 = 1000i16 + 234i16 - 50;
    let sh_u128 = (1u128 << 127) >> 3u8;
    let rot = 0x1234u16.rotate_left(4).swap_bytes().reverse_bits();
    let w8 = 120i8.wrapping_add(20);
    let sat16 = (-30000i16).saturating_sub(5000);
    let (ov_val, ov_flag) = 250u8.overflowing_add(10);
    let (ov128, ov128_f) = u128::MAX.overflowing_add(1);
    let chk = 100i16.checked_mul(400);
    let abs_u8 = a8.unsigned_abs();
    let adiff = (-5i8).abs_diff(3i8);
    let sgn = iszv.signum();
    println!(
        "ops={sum16}|{sh_u128}|{rot}|{w8}|{sat16}|{ov_val}:{ov_flag}|{ov128}:{ov128_f}|{chk:?}|{abs_u8}|{adiff}|{sgn}"
    );
    println!(
        "bits={}|{}|{}|{}",
        0xF0u8.leading_ones(), 0x0Fu8.trailing_ones(), 1024u16.trailing_zeros(), 1u128.leading_zeros()
    );

    // Byte & radix conversions
    let le16 = (-1234i16).to_le_bytes();
    let be128 = (0x0102030405060708090a0b0c0d0e0f10u128).to_be_bytes();
    let back16 = i16::from_le_bytes(le16);
    let back128 = u128::from_be_bytes(be128);
    let rad = i8::from_str_radix("-7f", 16)?;
    let rad_u128 = u128::from_str_radix("ffffffffffffffffffffffffffffffff", 16)?;
    println!("bytes={back16}|{back128:x}|{rad}|{rad_u128}");

    // f32 native formatting (1.1f32), precision, subnormals, total_cmp, bytes/bits
    let f1: f32 = 1.1f32;
    let f2 = 2.2f32;
    let fsum = f1 + f2;
    let neg_zero = -0.0f32;
    let sub: f32 = 1.4e-45f32;
    let nan32 = f32::NAN;
    let inf32 = f32::INFINITY;
    println!(
        "f32={f1}|{f1:?}|{fsum}|{:.6e}|{}|{}|{}|{}|{}|{}|{:?}",
        f1,
        f1.is_normal(),
        sub.is_subnormal(),
        neg_zero.is_sign_negative(),
        nan32.is_nan(),
        inf32.is_infinite(),
        f1.to_bits(),
        neg_zero.total_cmp(&0.0f32)
    );
    let f_bytes = f1.to_le_bytes();
    let f_round = f32::from_le_bytes(f_bytes);
    println!(
        "f32m={}|{}|{}|{}|{}|{}",
        f_round == f1,
        (-3.2f32).abs(),
        2.0f32.recip(),
        (-2.5f32).copysign(1.0f32),
        180.0f32.to_radians().round(),
        1.0f32.to_degrees().round()
    );

    // As casts (including saturating float -> int) & From
    let wide = i128::from(iszv as i64) + i128::from(c16);
    let sat_cast_i8 = 999.9f32 as i8;
    let sat_cast_u16 = f32::NAN as u16;
    let sat_neg = (-50.0f32) as u16;
    let f_trunc = 1.123456789012345f64 as f32;
    println!("casts={wide}|{sat_cast_i8}|{sat_cast_u16}|{sat_neg}|{f_trunc}|{}", u16::from(200u8));

    // Parsing, ranges (including high u128), BTreeMap/HashSet, formatting flags
    let p8: i8 = "-128".parse()?;
    let p128: u128 = "340282366920938463463374607431768211455".parse()?;
    let pf32: f32 = "1.1".parse()?;
    let mut range_sum = 0u128;
    for x in (u128::MAX - 2)..=u128::MAX {
        range_sum = range_sum.wrapping_add(x);
    }
    let mut map: BTreeMap<i128, u16> = BTreeMap::new();
    map.insert(i128::MIN, 1u16);
    map.insert(42, 9u16);
    println!("misc={p8}|{p128}|{pf32}|{range_sum}|{}|{:04x}", map.len(), -1i8);
    Ok(())
}
"#;
    let rep = assert_ok_differential("b1_missing_number_types_parity", src);
    assert!(rep.vm.stdout.contains("f32=1.1|1.1|"));

    // Verify overflow & panic parity across new number types
    for (label, panic_src) in [
        (
            "i8_add_overflow",
            "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { let x: i8 = 127; let _y = x + 1; Ok(()) }",
        ),
        (
            "i8_neg_overflow",
            "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { let x = i8::MIN; let _y = -x; Ok(()) }",
        ),
        (
            "u16_shift_overflow",
            "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { let x: u16 = 1; let s: u32 = 16; let _y = x << s; Ok(()) }",
        ),
        (
            "i128_mul_overflow",
            "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { let x: i128 = i128::MAX; let _y = x * 2; Ok(()) }",
        ),
        (
            "invalid_radix_panic",
            "use tine_std::prelude::*;\npub async fn run(_cx: Cx) -> Result<()> { let _ = i8::from_str_radix(\"10\", 1); Ok(()) }",
        ),
    ] {
        let rep = run_differential(panic_src, HostCallLog::default())
            .unwrap_or_else(|e| panic!("{label}: panic parity failed: {e}"));
        assert!(
            matches!(rep.vm.outcome, ExecutionOutcome::Panic(_)),
            "{label}: expected Panic, got {:?}",
            rep.vm.outcome
        );
    }
}

#[test]
fn b2_group1_std_fmt_and_debug_builders_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::fmt::{self, Alignment, Debug, Display, Formatter};

struct PadTester {
    tag: String,
    val: i32,
}

impl Display for PadTester {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        let align_code = match f.align() {
            Some(Alignment::Left) => "L",
            Some(Alignment::Right) => "R",
            Some(Alignment::Center) => "C",
            None => "N",
        };
        if f.alternate() {
            let s = format!(
                "{}:{}|w={:?},p={:?},fill={},al={}",
                self.tag,
                self.val,
                f.width(),
                f.precision(),
                f.fill(),
                align_code
            );
            f.pad(&s)
        } else if self.tag == "raw" {
            // Plain write! ignores outer width/align just like Rust
            write!(f, "{}:{}", self.tag, self.val)
        } else {
            let msg = format!("{}:{}", self.tag, self.val);
            f.pad(&msg)
        }
    }
}

impl Debug for PadTester {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("PadTester")
            .field("tag", &self.tag)
            .field("val", &self.val)
            .finish()
    }
}

struct TupleBox(i32, String);
impl Debug for TupleBox {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_tuple("TupleBox").field(&self.0).field(&self.1).finish()
    }
}
struct ListBox;
impl Debug for ListBox {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_list().entry(&10).entries([20, 30].into_iter()).finish()
    }
}
struct SetBox;
impl Debug for SetBox {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_set().entry(&"alpha").entries(["beta"].into_iter()).finish()
    }
}
struct MapBox;
impl Debug for MapBox {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_map()
            .entry(&"k1", &1)
            .key(&"k2")
            .value(&2)
            .entries([("k3", 3)].into_iter())
            .finish()
    }
}
struct NonEx;
impl Debug for NonEx {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("NonEx").field("a", &1).finish_non_exhaustive()
    }
}

struct AllBuilders {
    items: Vec<PadTester>,
}

impl Debug for AllBuilders {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("AllBuilders")
            .field("tuple", &TupleBox(7, "hi".to_string()))
            .field("list", &ListBox)
            .field("set", &SetBox)
            .field("map", &MapBox)
            .field("nonex", &NonEx)
            .field("items", &self.items)
            .finish()
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    let raw = PadTester { tag: "raw".to_string(), val: 5 };
    let padded = PadTester { tag: "hi".to_string(), val: 9 };
    let alt = PadTester { tag: "abcdef".to_string(), val: 12 };
    println!("raw=[{:>8}]", raw);
    println!("pad=[{:>8}]", padded);
    println!("fill=[{:*^9}]", padded);
    println!("prec=[{:.4}]", padded);
    println!("alt=[{:#>25.20}]", alt);
    println!("tostr={}|{}", raw.to_string(), padded.to_string());

    let ab = AllBuilders {
        items: vec![
            PadTester { tag: "x".to_string(), val: 1 },
            PadTester { tag: "y".to_string(), val: 2 },
        ],
    };
    println!("dbg={:?}", ab);
    println!("pretty={:#?}", ab);
    println!("nested={:#?}", (Some(&ab), vec![&padded]));
    Ok(())
}
"#;
    assert_ok_differential("b2_group1_std_fmt_and_debug_builders_parity", src);

    // Returning Err(fmt::Error) inside Display::fmt must panic identically
    let err_fmt_src = r#"
use tine_std::prelude::*;
use std::fmt::{self, Display, Formatter};

struct Boom;
impl Display for Boom {
    fn fmt(&self, _f: &mut Formatter) -> fmt::Result {
        Err(fmt::Error)
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    let _ = format!("{}", Boom);
    Ok(())
}
"#;
    let rep = run_differential(err_fmt_src, HostCallLog::default()).expect("err_fmt_src");
    assert!(matches!(rep.vm.outcome, ExecutionOutcome::Panic(_)));
}

#[test]
fn b2_group2_iterator_and_friends_parity() {
    let src = r#"
use tine_std::prelude::*;

struct Counter {
    cur: i32,
    end: i32,
}

impl Iterator for Counter {
    type Item = i32;
    fn next(&mut self) -> Option<i32> {
        if self.cur < self.end {
            let v = self.cur;
            self.cur += 1;
            Some(v)
        } else {
            None
        }
    }
}

impl DoubleEndedIterator for Counter {
    fn next_back(&mut self) -> Option<i32> {
        if self.cur < self.end {
            self.end -= 1;
            Some(self.end)
        } else {
            None
        }
    }
}

impl ExactSizeIterator for Counter {
    fn len(&self) -> usize {
        (self.end - self.cur) as usize
    }
}

struct Bag {
    xs: Vec<i32>,
}

struct BagIter {
    items: Vec<i32>,
    idx: usize,
}

impl Iterator for BagIter {
    type Item = i32;
    fn next(&mut self) -> Option<i32> {
        if self.idx < self.items.len() {
            let v = self.items[self.idx];
            self.idx += 1;
            Some(v)
        } else {
            None
        }
    }
}

impl IntoIterator for Bag {
    type Item = i32;
    type IntoIter = BagIter;
    fn into_iter(self) -> Self::IntoIter {
        BagIter { items: self.xs, idx: 0 }
    }
}

impl IntoIterator for &Bag {
    type Item = i32;
    type IntoIter = BagIter;
    fn into_iter(self) -> Self::IntoIter {
        BagIter { items: self.xs.clone(), idx: 0 }
    }
}

struct AccSum(i32);

impl FromIterator<i32> for AccSum {
    fn from_iter<I: IntoIterator<Item = i32>>(iter: I) -> Self {
        let mut total = 0;
        for v in iter {
            total += v;
        }
        AccSum(total)
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    let mut c = Counter { cur: 1, end: 6 };
    println!("len0={}", c.len());
    let first = c.next();
    let back = c.next_back();
    println!("ends={:?}|{:?}|len1={}", first, back, c.len());
    let rev_tail: Vec<i32> = Counter { cur: 10, end: 14 }.rev().collect();
    let piped: Vec<i32> = Counter { cur: 1, end: 8 }
        .filter(|x| *x % 2 == 1)
        .map(|x| x * 10)
        .collect();
    println!("rev={:?}|piped={:?}", rev_tail, piped);

    let acc: AccSum = Counter { cur: 1, end: 5 }.map(|x| x * 3).collect();
    println!("from_iter={}", acc.0);

    let bag = Bag { xs: vec![2, 4, 6] };
    let mut rsum = 0;
    for v in &bag {
        rsum += v;
    }
    let mut osum = 0;
    for v in bag {
        osum += v;
    }
    println!("bags={rsum}|{osum}");

    // std::iter::{once, repeat, empty, from_fn, successors}
    let o: Vec<i32> = std::iter::once(42).rev().collect();
    let e: Vec<i32> = std::iter::empty().rev().collect();
    let r: Vec<i32> = std::iter::repeat(7).take(4).collect();
    let mut n = 1;
    let f: Vec<i32> = std::iter::from_fn(|| {
        if n > 4 {
            None
        } else {
            let out = n * n;
            n += 1;
            Some(out)
        }
    }).collect();
    let s: Vec<i32> = std::iter::successors(Some(1), |prev| {
        println!("succ({})", *prev);
        if *prev >= 8 { None } else { Some(*prev * 2) }
    })
    .take(3)
    .collect();
    println!("iters={:?}|{:?}|{:?}|{:?}|{:?}", o, e, r, f, s);
    Ok(())
}
"#;
    assert_ok_differential("b2_group2_iterator_and_friends_parity", src);
}

#[test]
fn b2_group3_std_ops_and_indexing_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::ops::{
    Add, AddAssign, BitAnd, BitAndAssign, BitOr, BitOrAssign, BitXor, BitXorAssign, Div,
    DivAssign, Index, IndexMut, Mul, MulAssign, Neg, Not, Rem, RemAssign, Shl, ShlAssign, Shr,
    ShrAssign, Sub, SubAssign,
};

#[derive(Debug, PartialEq)]
struct Vec2 {
    x: i32,
    y: i32,
}

impl Add for Vec2 {
    type Output = Vec2;
    fn add(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x + rhs.x, y: self.y + rhs.y } }
}
impl Sub for Vec2 {
    type Output = Vec2;
    fn sub(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x - rhs.x, y: self.y - rhs.y } }
}
impl Mul for Vec2 {
    type Output = Vec2;
    fn mul(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x * rhs.x, y: self.y * rhs.y } }
}
impl Div for Vec2 {
    type Output = Vec2;
    fn div(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x / rhs.x, y: self.y / rhs.y } }
}
impl Rem for Vec2 {
    type Output = Vec2;
    fn rem(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x % rhs.x, y: self.y % rhs.y } }
}
impl Neg for Vec2 {
    type Output = Vec2;
    fn neg(self) -> Vec2 { Vec2 { x: -self.x, y: -self.y } }
}
impl Not for Vec2 {
    type Output = Vec2;
    fn not(self) -> Vec2 { Vec2 { x: !self.x, y: !self.y } }
}
impl BitAnd for Vec2 {
    type Output = Vec2;
    fn bitand(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x & rhs.x, y: self.y & rhs.y } }
}
impl BitOr for Vec2 {
    type Output = Vec2;
    fn bitor(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x | rhs.x, y: self.y | rhs.y } }
}
impl BitXor for Vec2 {
    type Output = Vec2;
    fn bitxor(self, rhs: Vec2) -> Vec2 { Vec2 { x: self.x ^ rhs.x, y: self.y ^ rhs.y } }
}
impl Shl<u32> for Vec2 {
    type Output = Vec2;
    fn shl(self, rhs: u32) -> Vec2 { Vec2 { x: self.x << rhs, y: self.y << rhs } }
}
impl Shr<u32> for Vec2 {
    type Output = Vec2;
    fn shr(self, rhs: u32) -> Vec2 { Vec2 { x: self.x >> rhs, y: self.y >> rhs } }
}

impl AddAssign for Vec2 {
    fn add_assign(&mut self, rhs: Vec2) { self.x += rhs.x; self.y += rhs.y; }
}
impl SubAssign for Vec2 {
    fn sub_assign(&mut self, rhs: Vec2) { self.x -= rhs.x; self.y -= rhs.y; }
}
impl MulAssign for Vec2 {
    fn mul_assign(&mut self, rhs: Vec2) { self.x *= rhs.x; self.y *= rhs.y; }
}
impl DivAssign for Vec2 {
    fn div_assign(&mut self, rhs: Vec2) { self.x /= rhs.x; self.y /= rhs.y; }
}
impl RemAssign for Vec2 {
    fn rem_assign(&mut self, rhs: Vec2) { self.x %= rhs.x; self.y %= rhs.y; }
}
impl BitAndAssign for Vec2 {
    fn bitand_assign(&mut self, rhs: Vec2) { self.x &= rhs.x; self.y &= rhs.y; }
}
impl BitOrAssign for Vec2 {
    fn bitor_assign(&mut self, rhs: Vec2) { self.x |= rhs.x; self.y |= rhs.y; }
}
impl BitXorAssign for Vec2 {
    fn bitxor_assign(&mut self, rhs: Vec2) { self.x ^= rhs.x; self.y ^= rhs.y; }
}
impl ShlAssign<u32> for Vec2 {
    fn shl_assign(&mut self, rhs: u32) { self.x <<= rhs; self.y <<= rhs; }
}
impl ShrAssign<u32> for Vec2 {
    fn shr_assign(&mut self, rhs: u32) { self.x >>= rhs; self.y >>= rhs; }
}

impl Index<usize> for Vec2 {
    type Output = i32;
    fn index(&self, idx: usize) -> &i32 {
        if idx == 0 { &self.x } else { &self.y }
    }
}
impl IndexMut<usize> for Vec2 {
    fn index_mut(&mut self, idx: usize) -> &mut i32 {
        if idx == 0 { &mut self.x } else { &mut self.y }
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    let a = Vec2 { x: 10, y: 20 } + Vec2 { x: 3, y: 4 };
    let b = Vec2 { x: 15, y: 7 } - Vec2 { x: 5, y: 2 };
    let c = Vec2 { x: 3, y: 4 } * Vec2 { x: 5, y: 6 };
    let d = Vec2 { x: 20, y: 9 } / Vec2 { x: 4, y: 2 };
    let e = Vec2 { x: 17, y: 10 } % Vec2 { x: 5, y: 3 };
    let f = -Vec2 { x: 7, y: -8 };
    let g = !Vec2 { x: 0, y: 1 };
    let h = ((Vec2 { x: 0b1100, y: 0b1010 } & Vec2 { x: 0b1010, y: 0b0110 })
        | Vec2 { x: 1, y: 0 })
        ^ Vec2 { x: 3, y: 3 };
    let sh = (Vec2 { x: 3, y: 5 } << 2u32) >> 1u32;

    let mut acc = Vec2 { x: 10, y: 20 };
    acc += Vec2 { x: 2, y: 3 };
    acc -= Vec2 { x: 1, y: 1 };
    acc *= Vec2 { x: 2, y: 2 };
    acc /= Vec2 { x: 2, y: 2 };
    acc %= Vec2 { x: 7, y: 9 };
    acc &= Vec2 { x: 0xff, y: 0xff };
    acc |= Vec2 { x: 8, y: 0 };
    acc ^= Vec2 { x: 1, y: 2 };
    acc <<= 1u32;
    acc >>= 1u32;
    println!("before_idx={}|{}", acc[0], acc[1]);
    acc[0] += 5;
    acc[1] = 99;
    println!("ops={:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}", a, b, c, d, e, f, g, h, sh, acc);
    Ok(())
}
"#;
    assert_ok_differential("b2_group3_std_ops_and_indexing_parity", src);
}

#[test]
fn b2_group4_std_error_and_rejections_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::error::Error;
use std::fmt::{self, Debug, Display, Formatter};

#[derive(Debug)]
struct InnerErr {
    code: i32,
}

impl Display for InnerErr {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "inner({})", self.code)
    }
}

impl Error for InnerErr {}

struct OuterErr {
    msg: String,
    inner: InnerErr,
}

impl Display for OuterErr {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        write!(f, "outer: {}", self.msg)
    }
}

impl Debug for OuterErr {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        f.debug_struct("OuterErr")
            .field("msg", &self.msg)
            .field("inner", &self.inner)
            .finish()
    }
}

impl Error for OuterErr {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.inner)
    }
}

impl From<OuterErr> for TineError {
    fn from(e: OuterErr) -> TineError {
        TineError::Custom(format!("{} <- {}", e, e.source().unwrap()))
    }
}

fn fallible() -> std::result::Result<(), OuterErr> {
    Err(OuterErr {
        msg: "bad".to_string(),
        inner: InnerErr { code: 404 },
    })
}

pub async fn run(_cx: Cx) -> Result<()> {
    let sample = OuterErr {
        msg: "ok".to_string(),
        inner: InnerErr { code: 7 },
    };
    let sref = sample.source().unwrap();
    println!("src={}|none={}", sref, sref.source().is_none());
    fallible()?;
    Ok(())
}
"#;
    let rep = run_differential(src, HostCallLog::default()).expect("b2_group4_std_error_and_rejections_parity");
    assert_eq!(rep.vm.stdout, rep.rustc.stdout);
    assert!(matches!(rep.vm.outcome, ExecutionOutcome::Err(TineError::Custom(ref s)) if s == "outer: bad <- inner(404)"));
    assert_eq!(rep.vm.outcome, rep.rustc.outcome);

    // Rejection parity: implementing std::error::Error without Display or Debug must be rejected
    verify_rejection_parity(
        r#"
use tine_std::prelude::*;
struct BadErr;
impl std::error::Error for BadErr {}
pub async fn run(_cx: Cx) -> Result<()> { let _ = BadErr; Ok(()) }
"#,
    )
    .expect("rejection parity for Error without Display/Debug");
}

#[test]
fn b4_rc_weak_refcell_cell_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};
use std::cell::{RefCell, Cell};
use std::error::Error;

#[derive(Debug)]
struct Node {
    name: String,
    parent: Weak<RefCell<Node>>,
    children: Vec<Rc<RefCell<Node>>>,
    score: Cell<i32>,
}

#[derive(Default, Clone, Debug, PartialEq)]
struct Pair {
    a: i32,
    b: i32,
}

pub async fn run(_cx: Cx) -> Result<()> {
    // Tree with Weak parents & Rc<RefCell<Node>> children
    let root = Rc::new(RefCell::new(Node {
        name: "root".to_string(),
        parent: Weak::new(),
        children: Vec::new(),
        score: Cell::new(10),
    }));
    let child = Rc::new(RefCell::new(Node {
        name: "child".to_string(),
        parent: Rc::downgrade(&root),
        children: Vec::new(),
        score: Cell::new(25),
    }));
    root.borrow_mut().children.push(Rc::clone(&child));

    let s1 = Rc::strong_count(&root);
    let w1 = Rc::weak_count(&root);
    let up_name = child.borrow().parent.upgrade().map(|p| p.borrow().name.clone()).unwrap();
    let weak_ref = Rc::downgrade(&child);
    let ws1 = weak_ref.strong_count();
    let ww1 = weak_ref.weak_count();
    let eq_self = Rc::ptr_eq(&root.borrow().children[0], &child);

    // Drop strong refs to child and confirm Weak fails upgrade and reports 0 weak_count
    root.borrow_mut().children.clear();
    drop(child);
    let up_after = weak_ref.upgrade().is_none();
    let ws2 = weak_ref.strong_count();
    let ww2 = weak_ref.weak_count();

    // try_borrow / try_borrow_mut & BorrowError / BorrowMutError
    let cell = RefCell::new(Pair { a: 3, b: 4 });
    let dbg_unborrowed = format!("{:?}", cell);
    let g_mut = cell.borrow_mut();
    let dbg_borrowed = format!("{:?}", cell);
    let e_read = match cell.try_borrow() {
        Err(e) => e,
        Ok(_) => panic!("expected borrow error"),
    };
    let e_write = match cell.try_borrow_mut() {
        Err(e) => e,
        Ok(_) => panic!("expected borrow_mut error"),
    };
    let err_msgs = format!(
        "{}|{:?}|{}|{:?}|{}",
        e_read,
        e_read,
        e_write,
        e_write,
        e_read.source().is_none()
    );
    drop(g_mut);

    let old_rep = cell.replace(Pair { a: 7, b: 8 });
    let taken = cell.take();
    let cur_after_take = cell.borrow().clone();
    let cell_cloned = cell.clone();
    *cell_cloned.borrow_mut() = Pair { a: 9, b: 10 };
    let eq_cells = cell == cell_cloned;
    let moved_out = cell.into_inner();

    // Rc::get_mut / Rc::make_mut / Rc::try_unwrap
    let mut cow = Rc::new(String::from("hi"));
    let can_get_alive = Rc::get_mut(&mut cow).is_some();
    let cow_w = Rc::downgrade(&cow);
    let can_get_weak = Rc::get_mut(&mut cow).is_some();
    Rc::make_mut(&mut cow).push('!');
    let cow_weak_alive = cow_w.upgrade().is_some();

    let mut cow2 = Rc::clone(&cow);
    Rc::make_mut(&mut cow2).push('?');
    let ptr_diff = !Rc::ptr_eq(&cow, &cow2);
    let unwrap_err = Rc::try_unwrap(Rc::clone(&cow));
    let got_err = unwrap_err.is_err();
    drop(unwrap_err);
    let cow_s = cow.to_string();
    let unwrapped = Rc::try_unwrap(cow).unwrap();

    // Cell operations + Debug + destructuring temp drops
    let c = Cell::new(100);
    c.set(200);
    let prev = c.replace(300);
    let took = c.take();
    let c_clone = c.clone();
    c_clone.set(42);
    let mut c_dbg_val = Cell::new(5);
    *c_dbg_val.get_mut() += 2;
    let c_dbg = format!("{:?}", c_dbg_val);
    let c_inner = c_dbg_val.into_inner();

    // BTreeMap with Rc<String> keys & tuple destructure `(a, _)` temp drop
    let mut map: BTreeMap<Rc<String>, i32> = BTreeMap::new();
    let k1 = Rc::new("alpha".to_string());
    map.insert(Rc::clone(&k1), 11);
    map.insert(Rc::new("beta".to_string()), 22);
    let map_got = map[&k1];

    let rc_keep = Rc::new(55);
    let rc_drop = Rc::new(66);
    let (kept, _) = (Rc::clone(&rc_keep), Rc::clone(&rc_drop));
    let sc_keep_before = Rc::strong_count(&rc_keep);
    let sc_drop_after = Rc::strong_count(&rc_drop);
    drop(kept);
    let sc_keep_after = Rc::strong_count(&rc_keep);

    // Borrow temporary in if condition must drop before mut borrow in body
    let flag = RefCell::new(true);
    if *flag.borrow() {
        *flag.borrow_mut() = false;
    }

    println!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{:?}|{:?}|{:?}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        s1, w1, up_name, ws1, ww1, eq_self, up_after, ws2, ww2,
        dbg_unborrowed, dbg_borrowed, err_msgs,
        old_rep, taken, cur_after_take, eq_cells, moved_out,
        can_get_alive, can_get_weak, cow_s, cow_weak_alive,
        cow2, ptr_diff, got_err, unwrapped,
        prev, took, c_clone.get(), c_dbg, c_inner,
        map_got, sc_keep_before, sc_drop_after, sc_keep_after, *flag.borrow()
    );
    Ok(())
}
"#;
    let rep = run_differential(src, HostCallLog::default()).expect("b4_rc_weak_refcell_cell_parity");
    assert_eq!(rep.vm.stdout, rep.rustc.stdout);
    assert_eq!(rep.vm.outcome, rep.rustc.outcome);
}

#[test]
fn b4_refcell_borrow_panic_parity() {
    for (label, stmt, expected) in [
        (
            "double_borrow_mut",
            "let c = RefCell::new(1); let _a = c.borrow_mut(); let _b = c.borrow_mut();",
            "RefCell already borrowed",
        ),
        (
            "borrow_then_borrow_mut",
            "let c = RefCell::new(1); let _a = c.borrow(); let _b = c.borrow_mut();",
            "RefCell already borrowed",
        ),
        (
            "borrow_mut_then_borrow",
            "let c = RefCell::new(1); let _a = c.borrow_mut(); let _b = c.borrow();",
            "RefCell already mutably borrowed",
        ),
        (
            "borrow_mut_then_replace",
            "let c = RefCell::new(1); let _a = c.borrow_mut(); let _ = c.replace(2);",
            "RefCell already borrowed",
        ),
        (
            "borrow_mut_then_clone",
            "let c = RefCell::new(1); let _a = c.borrow_mut(); let _ = c.clone();",
            "RefCell already mutably borrowed",
        ),
    ] {
        let src = format!(
            "use tine_std::prelude::*;\nuse std::cell::RefCell;\npub async fn run(_cx: Cx) -> Result<()> {{ {stmt} Ok(()) }}"
        );
        assert_panic_differential(label, &src, expected);
    }

    // Rejection parity for B4 address-exposure and thread-sync rejections
    for bad in [
        r#"
use tine_std::prelude::*;
use std::rc::Rc;
pub async fn run(_cx: Cx) -> Result<()> {
    let r = Rc::new(1);
    let _p = Rc::as_ptr(&r);
    Ok(())
}
"#,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let x = 1;
    let _ = format!("{:p}", &x);
    Ok(())
}
"#,
        r#"
use tine_std::prelude::*;
pub async fn run(_cx: Cx) -> Result<()> {
    let x = 1;
    let _p = &x as *const i32;
    Ok(())
}
"#,
        r#"
use tine_std::prelude::*;
use std::sync::Arc;
pub async fn run(_cx: Cx) -> Result<()> { let _ = Arc::new(1); Ok(()) }
"#,
        r#"
use tine_std::prelude::*;
use std::cell::UnsafeCell;
pub async fn run(_cx: Cx) -> Result<()> { let _ = UnsafeCell::new(1); Ok(()) }
"#,
    ] {
        let res = run_differential(bad, HostCallLog::default());
        assert!(res.is_err(), "expected rejection for:\n{bad}");
    }
}

#[test]
fn b5_ten_repo_read_futures_join_all_and_replay() {
    let tmp = tempfile::TempDir::new().unwrap();
    for i in 0..10 {
        std::fs::write(tmp.path().join(format!("f{i}.txt")), format!("val-{i}\n")).unwrap();
    }

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let names: Vec<String> = (0..10).map(|i| format!("f{i}.txt")).collect();
    let mut futs = Vec::new();
    for p in &names {
        futs.push(cx.repo.read_to_string(p));
    }
    let results = join_all(futs).await;
    let mut parts = Vec::new();
    for r in results {
        let s = r?;
        parts.push(s.trim().to_string());
    }
    println!("joined={}", parts.join(","));
    Ok(())
}
"#;
    let report = run_differential_sim(src, tmp.path(), SimFixture::default())
        .expect("b5_ten_repo_read_futures_join_all_and_replay");
    assert_eq!(report.vm.outcome, ExecutionOutcome::Ok);
    assert_eq!(
        report.vm.stdout,
        "joined=val-0,val-1,val-2,val-3,val-4,val-5,val-6,val-7,val-8,val-9\n"
    );
    assert_eq!(report.vm.host_log.records.len(), 10);

    // Also verify bit-exact VM replay via ReplayHost.
    let checked = tine_check::check_source(src, tine_check::CheckOptions::all());
    assert!(!checked.has_errors(), "{}", checked.render("<b5>"));
    let module = tine_bc::compile_program(&checked.program).unwrap();
    let mut vm = tine_vm::Vm::new(module, false, tine_vm::VmLimits::default()).unwrap();
    let replay_host = tine_std::host::ReplayHost::new(report.vm.host_log.clone());
    let outcome = vm.run_with_backend(&replay_host);
    assert!(matches!(outcome, tine_vm::VmOutcome::Finished(_)));
    assert_eq!(vm.stdout, report.vm.stdout);
    assert!(replay_host.is_exhausted());
}

#[test]
fn b5_async_blocks_closures_interleaving_join_any_and_agent_await() {
    let tmp = tempfile::TempDir::new().unwrap();
    for i in 0..5 {
        std::fs::write(
            tmp.path().join(format!("p{i}.txt")),
            format!("item-{i}:{}", "x".repeat(i + 1)),
        )
        .unwrap();
    }

    let src = r#"
use tine_std::prelude::*;

async fn nested_pair(repo: &Dir, idx: usize) -> Result<String> {
    let mut inner = Vec::new();
    for k in 0..2 {
        let p = format!("p{}.txt", (idx + k) % 5);
        inner.push(async move { repo.read_to_string(&p).await });
    }
    let vals = join_all(inner).await;
    Ok(format!("{}|{}", vals[0].as_ref().unwrap(), vals[1].as_ref().unwrap()))
}

pub async fn run(cx: Cx) -> Result<()> {
    // 1. Plain async {} block + async move {} multi-await interleaving (read_to_string then metadata)
    let inline_fut = async {
        let first = cx.repo.read_to_string("p0.txt").await?;
        Ok::<String, TineError>(format!("blk:{first}"))
    };
    let inline_res = inline_fut.await?;

    let mut multi = Vec::new();
    for i in 0..4 {
        let repo = &cx.repo;
        let path = format!("p{i}.txt");
        multi.push(async move {
            let txt = repo.read_to_string(&path).await?;
            let meta = repo.metadata(&path).await?;
            Ok::<String, TineError>(format!("{txt}:{}", meta.len))
        });
    }
    let multi_res = join_all(multi).await;
    let mut multi_strs = Vec::new();
    for r in multi_res {
        multi_strs.push(r?);
    }

    // 2. async || and async move || closures, plus || async move { ... } returning futures
    let ac = async |i: usize| -> Result<String> {
        let txt = cx.repo.read_to_string(&format!("p{i}.txt")).await?;
        let now = cx.clock.now().await?;
        Ok(format!("ac({i})={txt}@{now}"))
    };
    let mut ac_futs = Vec::new();
    for i in 0..3 {
        ac_futs.push(ac(i));
    }
    let ac_res = join_all(ac_futs).await;
    let mut ac_strs = Vec::new();
    for r in ac_res {
        ac_strs.push(r?);
    }

    let seed = String::from("mv");
    let repo_mv = &cx.repo;
    let ac_move = async move |tag: usize| -> Result<String> {
        let r = repo_mv.read_to_string(&format!("p{tag}.txt")).await?;
        Ok(format!("{seed}-{tag}:{r}"))
    };
    let ac_move_out = ac_move(4).await?;

    let ret_blk = |i: usize| {
        let repo = &cx.repo;
        async move {
            repo.exists(&format!("p{i}.txt")).await
        }
    };
    let exists_0 = ret_blk(0).await?;

    // 3. join_any over mixed pure + I/O futures, then join_all(remaining)
    let mut race_futs = Vec::new();
    for i in 0..4 {
        let repo = &cx.repo;
        race_futs.push(async move {
            if i == 2 {
                Ok::<String, TineError>(format!("pure-{i}"))
            } else {
                let s = repo.read_to_string(&format!("p{i}.txt")).await?;
                Ok::<String, TineError>(format!("io-{i}:{s}"))
            }
        });
    }
    let (win_idx, win_res, remaining) = join_any(race_futs).await?;
    let rest_res = join_all(remaining).await;
    let mut rest_strs = Vec::new();
    for r in rest_res {
        rest_strs.push(r?);
    }

    // 4. Nested join_all
    let mut outer = Vec::new();
    for i in 0..2 {
        let repo = &cx.repo;
        outer.push(async move { nested_pair(repo, i).await });
    }
    let outer_res = join_all(outer).await;
    let mut outer_strs = Vec::new();
    for r in outer_res {
        outer_strs.push(r?);
    }

    // 5. AgentHandle.await via IntoFuture
    let handle = cx.agents.spawn(Task::new("check-b5")).await?;
    let rep = handle.await?;

    println!(
        "{inline_res}#{}#{}#{ac_move_out}#{exists_0}#win={win_idx}:{},rest={}#{}#{}",
        multi_strs.join(","),
        ac_strs.join(","),
        win_res?,
        rest_strs.join(","),
        outer_strs.join(";"),
        rep.summary()
    );
    Ok(())
}
"#;
    let sim = SimFixture {
        clock_seed: 1_700_000_000_000,
        agents: vec![AgentReplyRule {
            prompt_contains: "check-b5".to_string(),
            found: true,
            summary: "agent-awaited".to_string(),
            text: "done".to_string(),
            status: "ok".to_string(),
            ok: true,
            data: JsonValue::Int(7),
        }],
        ..SimFixture::default()
    };

    let report = run_differential_sim(src, tmp.path(), sim)
        .expect("b5_async_blocks_closures_interleaving_join_any_and_agent_await");
    assert_eq!(report.vm.outcome, ExecutionOutcome::Ok);
    assert!(report.vm.stdout.contains("win=2:pure-2"));
    assert!(report.vm.stdout.contains("agent-awaited"));
    // Verify multi-await host-call interleaving was round-robin 0..4 read_to_string before 0..4 metadata:
    let read_positions: Vec<_> = report
        .vm
        .host_log
        .records
        .iter()
        .enumerate()
        .filter(|(_, r)| r.capability == "repo" && (r.method == "read_to_string" || r.method == "metadata"))
        .map(|(_, r)| (r.method.as_str(), r.args["path"].as_str().unwrap_or("")))
        .collect();
    assert!(read_positions.windows(2).any(|w| {
        w == [("read_to_string", "p0.txt"), ("read_to_string", "p1.txt")]
    }));
}

#[test]
fn targeted_rust_195_to_1100_parity() {
    // 1. First-class never type `!`, uninhabited exhaustiveness, `Box<[T; N]>` iteration,
    //    `if let` match guards, `&&`-chained `let` guards, and passing `assert_matches!`.
    let src = r#"
use tine_std::prelude::*;
use std::assert_matches;

#[allow(dead_code)]
enum Void {}

#[allow(dead_code)]
enum AliveOrNever {
    Alive(i32),
    Dead(!),
}

fn helper_never_err(v: i32) -> std::result::Result<i32, !> {
    Ok(v * 2)
}

fn propagate_never(v: i32) -> std::result::Result<i32, !> {
    let doubled = helper_never_err(v)?;
    Ok(doubled + 1)
}

fn absurd_void(v: Void) -> i32 {
    match v {}
}

fn absurd_never(x: !) -> i32 {
    match x {}
}

fn opt_label(flag: bool) -> Option<String> {
    if flag {
        Some(String::from("hello-guard"))
    } else {
        None
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;

    // `!` exhaustiveness and irrefutable `let`
    let r: std::result::Result<i32, !> = propagate_never(20);
    let Ok(x1) = r;
    let x2 = match propagate_never(10) {
        Ok(n) => n,
    };
    let o: Option<!> = None;
    let None = o;
    let o2: Option<!> = None;
    let none_val = match o2 {
        None => 77,
    };
    let aon = AliveOrNever::Alive(9);
    let AliveOrNever::Alive(a1) = aon;
    let aon2 = AliveOrNever::Alive(12);
    let a2 = match aon2 {
        AliveOrNever::Alive(v) => v,
    };
    if false {
        let _: fn(Void) -> i32 = absurd_void;
        let _: fn(!) -> i32 = absurd_never;
    }
    println!("never={x1},{x2},{none_val},{a1},{a2}");

    // `if let` match guards and `&&`-chained `let` guards (with non-Copy String drops)
    let pairs = [
        (Some(10), true, Some(5)),
        (Some(10), false, Some(5)),
        (Some(10), true, None),
        (Some(2), true, Some(100)),
        (None, true, Some(1)),
    ];
    let mut guard_out = Vec::new();
    for (p, flag, opt_n) in pairs {
        let chosen = match p {
            Some(v) if let Some(s) = opt_label(flag) && let Some(n) = opt_n && s.len() > n => {
                format!("{}:{}", v + (n as i32), s)
            }
            Some(v) if let Some(n) = opt_n && v + (n as i32) > 50 => format!("big:{v}"),
            Some(v) => format!("plain:{v}"),
            None => String::from("none"),
        };
        guard_out.push(chosen);
    }
    println!("guards={}", guard_out.join("|"));

    // `if let` / `while let` chains with mixed conditions
    let a = Some(String::from("abc"));
    let b = Some(3usize);
    let chain_res = if let Some(s) = a && let Some(n) = b && s.len() == n {
        s
    } else {
        String::from("miss")
    };
    let mut seq = [Some(1), Some(2), Some(5), Some(3)].into_iter();
    let mut while_sum = 0;
    while let Some(Some(v)) = seq.next() && v < 4 {
        if v == 1 {
            continue;
        }
        while_sum += v;
    }
    println!("chains={chain_res},{while_sum}");

    // Passing `assert_matches!` (unqualified prelude + qualified `std::assert_matches!`)
    let target = Some(42);
    assert_matches!(target, Some(v) if v > 10);
    std::assert_matches!(Ok::<i32, String>(7), Ok(7), "unexpected");

    // `Box<[T; N]>`, `&Box<[T; N]>`, `&mut Box<[T; N]>`, flatten
    let mut bx = Box::new([1, 2, 3]);
    let mut ref_sum = 0;
    for r in &bx {
        ref_sum += *r;
    }
    for r in &mut bx {
        *r += 10;
    }
    let mut into_ref_sum = 0;
    for r in (&bx).into_iter() {
        into_ref_sum += *r;
    }
    let mut owned_sum = 0;
    for v in bx {
        owned_sum += v;
    }
    let b2 = Box::new([100, 200]).into_iter();
    let b2_sum: i32 = b2.sum();
    let nested = vec![Box::new([1, 2]), Box::new([3, 4])];
    let flat: Vec<i32> = nested.into_iter().flatten().collect();
    println!("box={ref_sum},{into_ref_sum},{owned_sum},{b2_sum},{flat:?}");

    Ok(())
}
"#;
    assert_ok_differential("rust_195_to_1100_parity", src);

    // 2. `assert_matches!` panic parity (default and custom guarded message)
    let am_default_panic = wrap_run(
        r#"
    assert_matches!(Some(2), Some(1));
"#,
    );
    assert_panic_differential(
        "assert_matches_default_panic",
        &am_default_panic,
        "assertion `left matches right` failed\n  left: Some(2)\n right: Some(1)",
    );

    let am_custom_panic = wrap_run(
        r#"
    std::assert_matches!(Some(2), Some(x) if x == 1, "custom msg {}", 42);
"#,
    );
    assert_panic_differential(
        "assert_matches_custom_panic",
        &am_custom_panic,
        "assertion `left matches right` failed: custom msg 42\n  left: Some(2)\n right: Some(x) if x == 1",
    );

    // 3. Exact Rust 1.100.1 panic parity for `from_str_radix` and UTF-8 start/end boundaries
    let radix_panic = wrap_run(
        r#"
    let _ = i32::from_str_radix("10", 1);
"#,
    );
    assert_panic_differential(
        "from_str_radix_1100",
        &radix_panic,
        "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 1",
    );

    let utf8_end_panic = wrap_run(
        r#"
    let s = String::from("héllo");
    let _ = &s[1..2];
"#,
    );
    assert_panic_differential(
        "utf8_end_boundary_1100",
        &utf8_end_panic,
        "end byte index 2 is not a char boundary",
    );

    let utf8_start_panic = wrap_run(
        r#"
    let s = String::from("héllo");
    let _ = &s[2..3];
"#,
    );
    assert_panic_differential(
        "utf8_start_boundary_1100",
        &utf8_start_panic,
        "start byte index 2 is not a char boundary",
    );
}

#[test]
fn wave2_v1_range_inclusive_and_iterator_loops_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

pub async fn run(_cx: Cx) -> Result<()> {
    // 1. Scalar integer Range / RangeInclusive boundary parity (including MAX & empty ranges).
    let mut sum_u8: u32 = 0;
    let mut count_u8: u32 = 0;
    for i in 0u8..=255u8 {
        if i == 3 {
            continue;
        }
        sum_u8 += i as u32;
        count_u8 += 1;
    }
    let mut max_only: u32 = 0;
    for i in 255u8..=255u8 {
        max_only += i as u32;
    }
    let mut empty_inc: u32 = 0;
    for i in 10u8..=5u8 {
        empty_inc += i as u32;
    }
    let mut empty_exc: i32 = 0;
    for i in 10i32..10i32 {
        empty_exc += i;
    }
    let mut signed_sum: i32 = 0;
    for i in -128i8..=127i8 {
        if i > 10 {
            break;
        }
        signed_sum += i as i32;
    }
    let mut u16_sum: u32 = 0;
    for i in 65530u16..=65535u16 {
        u16_sum += i as u32;
    }

    // 2. Non-allocating IterNextJump consumers + collect/extend.
    let items = vec![10i64, 20, 30, 40, 50];
    let folded: i64 = items.iter().copied().fold(5, |acc, x| acc + x);
    let summed: i64 = items.iter().copied().sum();
    let counted: usize = items.iter().filter(|x| **x >= 20).count();
    let any_big: bool = items.iter().any(|x| *x == 40);
    let all_pos: bool = items.iter().all(|x| *x > 0);
    let found = items.iter().find(|x| **x > 25).copied();
    let pos = items.iter().position(|x| *x == 30);
    let mut each_sum: i64 = 0;
    items.iter().for_each(|x| {
        each_sum += *x;
    });
    let last_v = items.iter().copied().last();
    let nth_v = items.iter().copied().nth(2);
    let min_v = items.iter().copied().min();
    let max_v = items.iter().copied().max();
    let min_k = items.iter().copied().min_by_key(|x| 100 - *x);
    let max_k = items.iter().copied().max_by_key(|x| 100 - *x);

    let mut ext_vec: Vec<i64> = vec![1];
    ext_vec.extend(items.iter().copied().map(|x| x + 1));

    let collected: Vec<i64> = (1..=4).map(|x| x * 10).collect();

    let mut pairs: BTreeMap<String, i32> = BTreeMap::new();
    pairs.insert("a".to_string(), 1);
    let mut extra_pairs: BTreeMap<String, i32> = BTreeMap::new();
    extra_pairs.insert("b".to_string(), 2);
    extra_pairs.insert("c".to_string(), 3);
    pairs.extend(extra_pairs);
    let mut map_acc = 0;
    for (k, v) in &pairs {
        map_acc += (k.len() as i32) * *v;
    }

    // 3. Ownership hygiene: container shrinks + match guard with non-Copy Option<String>.
    let marker = Rc::new(RefCell::new(0i32));
    let mut owned_vec = vec![
        Rc::clone(&marker),
        Rc::clone(&marker),
        Rc::clone(&marker),
        Rc::clone(&marker),
    ];
    let c_before = Rc::strong_count(&marker);
    let _popped = owned_vec.pop();
    let c_after_pop = Rc::strong_count(&marker);
    owned_vec.truncate(1);
    let c_after_trunc = Rc::strong_count(&marker);
    owned_vec.clear();
    let c_after_clear = Rc::strong_count(&marker);

    let guarded_opt: Option<String> = Some("hello".to_string());
    let guarded_res = match guarded_opt {
        Some(ref s) if s.len() > 10 => "too-long".to_string(),
        Some(s) => s,
        None => "none".to_string(),
    };

    println!(
        "u8=({sum_u8},{count_u8},{max_only},{empty_inc},{empty_exc}) s8={signed_sum} u16={u16_sum} \
         iters=({folded},{summed},{counted},{any_big},{all_pos},{found:?},{pos:?},{each_sum},{last_v:?},{nth_v:?},{min_v:?},{max_v:?},{min_k:?},{max_k:?}) \
         ext={ext_vec:?} col={collected:?} map={map_acc} rc=({c_before},{c_after_pop},{c_after_trunc},{c_after_clear}) \
         guard={guarded_res}"
    );
    Ok(())
}
"#;
    assert_ok_differential("wave2_v1_range_inclusive_and_iterator_loops_parity", src);
}

#[test]
fn wave1_p15_p16_p17_p18_differential_parity() {
    let src = r#"
use tine_std::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

pub async fn run(_cx: Cx) -> Result<()> {
    // P15: Map/Set owned insertions + borrowed (&str / String) lookups & removals.
    let mut bm: BTreeMap<String, i32> = BTreeMap::new();
    bm.insert("alpha".to_string(), 10);
    bm.insert("beta".to_string(), 20);
    let bm_has = bm.contains_key("alpha");
    let bm_get = bm.get("beta").copied();
    let bm_rem = bm.remove("alpha");

    let mut hm: HashMap<String, i32> = HashMap::new();
    hm.insert("k1".to_string(), 7);
    hm.insert("k2".to_string(), 9);
    let hm_get = hm.get("k1").copied();
    let hm_has = hm.contains_key("k2");
    let hm_rem = hm.remove("k1");

    let mut bs: BTreeSet<String> = BTreeSet::new();
    bs.insert("x".to_string());
    bs.insert("y".to_string());
    let bs_has = bs.contains("x");
    let bs_rem = bs.remove("x");

    let mut hs: HashSet<String> = HashSet::new();
    hs.insert("p".to_string());
    hs.insert("q".to_string());
    let hs_has = hs.contains("p");
    let hs_rem = hs.remove("q");

    // P16: JsonValue annotation + diverging branches inside loops/if.
    let mut jv: JsonValue = JsonValue::Object(BTreeMap::new());
    if let JsonValue::Object(m) = &mut jv {
        m.insert("ok".to_string(), JsonValue::Bool(true));
    }
    let mut div_acc = 0i32;
    for i in 0i32..5 {
        let step: i32 = if i == 3 { break } else { i * 2 };
        div_acc += step;
    }

    // P17: &T / &&T / &mut T arithmetic, bitwise, unary, and comparisons, plus &String == &str.
    let a: i32 = 12;
    let b: i32 = 5;
    let ra: &i32 = &a;
    let rra: &&i32 = &ra;
    let rb: &i32 = &b;
    let mut a_mut: i32 = 12;
    let mut_a: &mut i32 = &mut a_mut;
    let arith = (*mut_a + **rra) + (ra - rb) + (*rra * rb) + (ra / rb) + (ra % rb);
    let bits = (ra & rb) ^ (ra | rb) ^ (ra << 1) ^ (ra >> 1);
    let un = (-ra) + (!rb);
    let cmp_refs = (ra == &12) && (rra == &&12) && (ra < &20) && (rb <= ra) && (ra > rb) && (ra >= rb);
    let mut m1 = 10i32;
    let mut m2 = 20i32;
    let rm1: &mut i32 = &mut m1;
    let rm2: &mut i32 = &mut m2;
    let mut_cmp = (rm1 < rm2) && (rm1 != rm2);

    let owned_s = String::from("hello-p17");
    let r_str: &String = &owned_s;
    let slice_str: &str = "hello-p17";
    let str_eq = r_str == slice_str;

    // P18: String::from as function value, .into(), .sort_unstable().
    let make_string = String::from;
    let s_from_fn: String = make_string("fn-val");
    let s_into: String = "into-val".into();
    let i64_into: i64 = 42i32.into();
    let mut sortable = vec![9i32, 1, 5, 3, 7, 2];
    sortable.sort_unstable();

    println!(
        "bm=({bm_has},{bm_get:?},{bm_rem:?}) hm=({hm_get:?},{hm_has},{hm_rem:?}) \
         bs=({bs_has},{bs_rem}) hs=({hs_has},{hs_rem}) jv={jv:?} div={div_acc} \
         p17=({arith},{bits},{un},{cmp_refs},{mut_cmp},{str_eq}) \
         p18=({s_from_fn},{s_into},{i64_into},{sortable:?})"
    );
    Ok(())
}
"#;
    assert_ok_differential("wave1_p15_p16_p17_p18_differential_parity", src);
}

#[test]
fn wave2_p13_bad_reply_vs_guest_error_oracle() {
    // 1. Valid GuestError (ok: false) translates to Result::Err(TineError) on both tine_vm & rustc.
    let err_src = wrap_run(
        r#"
    let _txt = cx.repo.read_to_string("does_not_exist.txt").await?;
"#
    );
    let mut read_args = BTreeMap::new();
    read_args.insert(
        "path".to_string(),
        JsonValue::String("does_not_exist.txt".to_string()),
    );
    read_args.insert("root".to_string(), JsonValue::String(".".to_string()));
    let guest_err_log = HostCallLog {
        records: vec![HostCallRecord {
            capability: "repo".into(),
            method: "read_to_string".into(),
            args: JsonValue::Object(read_args),
            result: Err(TineError::NotFound("file missing".into())),
        }],
    };
    let err_report = run_differential(&err_src, guest_err_log)
        .expect("valid GuestError should produce Ok differential report");
    assert_eq!(
        err_report.vm.outcome,
        ExecutionOutcome::Err(TineError::NotFound("file missing".into()))
    );
    assert_eq!(err_report.vm.outcome, err_report.rustc.outcome);

    // 2. Malformed host reply (ok: true with wrong schema type) triggers BadReply VM error,
    // NEVER silently coerced or turned into a catchable guest Result::Err.
    let clock_src = wrap_run(
        r#"
    let now = cx.clock.now().await?;
    println!("now={now}");
"#
    );
    let bad_reply_log = HostCallLog {
        records: vec![HostCallRecord {
            capability: "clock".into(),
            method: "now".into(),
            args: JsonValue::Object(BTreeMap::new()),
            result: Ok(JsonValue::String("not-a-timestamp".into())),
        }],
    };
    match run_differential(&clock_src, bad_reply_log) {
        Err(tine_oracle::OracleError::VmInternalError(msg)) => {
            assert!(
                msg.contains("bad host reply"),
                "expected bad host reply error, got: {msg}"
            );
        }
        other => panic!("expected OracleError::VmInternalError(BadReply), got {other:?}"),
    }
}
