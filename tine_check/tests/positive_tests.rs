use std::fs;
use std::path::PathBuf;
use tine_check::{
    CapProfile, CheckOptions, MemoryModuleProvider, check_source, check_source_with_provider,
};

fn ok_opts() -> CheckOptions {
    CheckOptions::default()
}

fn lib_opts() -> CheckOptions {
    CheckOptions {
        require_entrypoint: false,
        ..CheckOptions::default()
    }
}

fn assert_ok(src: &str, opts: CheckOptions) -> tine_check::CheckOutput {
    let out = check_source(src, opts);
    assert!(
        !out.has_errors(),
        "expected no errors, got:\n{}",
        out.render("test.rs")
    );
    out
}

#[test]
fn check_all_55_fixture_solutions() {
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("fixtures");
    let mut entries: Vec<_> = fs::read_dir(&fixtures_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir() && e.path().join("solution.rs").exists())
        .collect();
    entries.sort_by_key(|e| e.file_name());
    assert_eq!(entries.len(), 55, "expected 55 fixture directories");

    for entry in entries {
        let sol_path = entry.path().join("solution.rs");
        if !sol_path.exists() {
            continue;
        }
        let src = fs::read_to_string(&sol_path).unwrap();
        let out = check_source(&src, CheckOptions::all());
        assert!(
            !out.has_errors(),
            "fixture {} failed tine_check:\n{}",
            entry.file_name().to_string_lossy(),
            out.render(&sol_path.display().to_string())
        );
        assert!(
            out.program.entry_fn.is_some(),
            "fixture {} missing entry_fn",
            entry.file_name().to_string_lossy()
        );
    }
}

#[test]
fn q2_self_getters_and_projections() {
    let src = r#"
use tine_std::prelude::*;

#[derive(Debug, Clone)]
pub struct AuditItem {
    path: String,
    summary: String,
    tags: Vec<String>,
    note: Option<String>,
}

impl AuditItem {
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn label(&self) -> &str {
        if self.summary.is_empty() {
            "empty"
        } else {
            &self.summary
        }
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    pub fn first_tag(&self) -> Option<&str> {
        self.tags.first().map(|s| s.as_str())
    }

    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    pub fn path_mut(&mut self) -> &mut String {
        &mut self.path
    }

    pub fn file_name(&self) -> Option<&str> {
        tine_std::path::file_name(&self.path)
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let mut item = AuditItem {
        path: String::from("src/db.rs"),
        summary: String::from("ok"),
        tags: vec![String::from("sql")],
        note: Some(String::from("checked")),
    };
    assert_eq!(item.path(), "src/db.rs");
    assert_eq!(item.label(), "ok");
    assert_eq!(item.tags().len(), 1);
    assert_eq!(item.first_tag(), Some("sql"));
    assert_eq!(item.note(), Some("checked"));
    assert_eq!(item.file_name(), Some("db.rs"));
    item.path_mut().push_str(".bak");
    cx.work.write("out.txt", item.path()).await?;
    Ok(())
}
"#;
    assert_ok(src, ok_opts());
}

#[test]
fn q3_private_impl_iterator_helpers() {
    let src = r#"
use tine_std::prelude::*;

fn clean_lines(input: &str) -> impl Iterator<Item = &str> {
    input
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
}

fn owned_upper(items: &[String]) -> impl Iterator<Item = String> {
    items.iter().map(|s| s.to_uppercase())
}

pub async fn run(_cx: Cx) -> Result<()> {
    let txt = "// comment\n  alpha  \n\n  beta  \n";
    let collected: Vec<&str> = clean_lines(txt).collect();
    assert_eq!(collected.len(), 2);

    let owned: Vec<String> = collected.iter().map(|s| s.to_string()).collect();
    let uppers: Vec<String> = owned_upper(&owned).collect();
    assert_eq!(uppers[0], "ALPHA");
    Ok(())
}
"#;
    assert_ok(src, ok_opts());
}

#[test]
fn box_dyn_trait_and_default_methods() {
    let src = r#"
use tine_std::prelude::*;

pub trait Rule {
    fn id(&self) -> &str;
    fn check(&self, line: &str) -> bool;
    fn severity(&self) -> i32 {
        1
    }
}

pub struct SqlRule {
    pub name: String,
}

impl Rule for SqlRule {
    fn id(&self) -> &str {
        &self.name
    }

    fn check(&self, line: &str) -> bool {
        line.contains("SELECT")
    }
}

pub struct SecretRule;

impl Rule for SecretRule {
    fn id(&self) -> &str {
        "secret"
    }

    fn check(&self, line: &str) -> bool {
        line.contains("API_KEY")
    }

    fn severity(&self) -> i32 {
        3
    }
}

pub async fn run(_cx: Cx) -> Result<()> {
    let rules: Vec<Box<dyn Rule>> = vec![
        Box::new(SqlRule { name: String::from("sql") }),
        Box::new(SecretRule),
    ];
    let mut score = 0i32;
    for r in &rules {
        if r.check("SELECT * FROM users API_KEY") {
            score += r.severity();
        }
        println!("rule={} sev={}", r.id(), r.severity());
    }
    assert_eq!(score, 4);
    Ok(())
}
"#;
    assert_ok(src, ok_opts());
}

#[test]
fn generics_derives_closures_iterators_and_control_flow() {
    let src = r#"
use tine_std::prelude::*;

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
struct Coord {
    x: i32,
    y: i32,
}

#[derive(Clone, Debug, PartialEq)]
enum Either<L, R> {
    Left(L),
    Right(R),
}

struct Pair<A, B> {
    first: A,
    second: B,
}

impl<A, B> Pair<A, B> {
    fn new(first: A, second: B) -> Self {
        Self { first, second }
    }

    fn swap(self) -> Pair<B, A> {
        Pair {
            first: self.second,
            second: self.first,
        }
    }
}

fn first_or<T: Clone>(slice: &[T], fallback: T) -> T {
    match slice.first() {
        Some(v) => v.clone(),
        None => fallback,
    }
}

fn apply_twice<F: Fn(i32) -> i32>(x: i32, f: F) -> i32 {
    f(f(x))
}

mod helpers {
    pub fn double(v: i32) -> i32 {
        v * 2
    }
}

#[allow(dead_code)]
fn test_all() -> Result<()> {
    let c = Coord::default();
    let mut set: HashSet<Coord> = HashSet::new();
    set.insert(c);
    assert!(set.contains(&Coord { x: 0, y: 0 }));

    let p = Pair::new(1i32, String::from("hi"));
    let swapped = p.swap();
    assert_eq!(swapped.first, "hi");

    let e: Either<i32, String> = Either::Left(42);
    let msg = match e {
        Either::Left(n) if n > 10 => format!("big {n}"),
        Either::Left(n) => format!("small {n}"),
        Either::Right(s) => s,
    };
    assert_eq!(msg, "big 42");

    let Some(first_ch) = msg.chars().next() else {
        return Err(TineError::Custom("empty".to_string()));
    };
    assert_eq!(first_ch, 'b');

    let found = 'outer: {
        for i in (0..10).rev() {
            if i == 5 {
                break 'outer i * 10;
            }
        }
        0
    };
    assert_eq!(found, 50);

    let nums = vec![1, 2, 3, 4, 5];
    let sum_sq: i32 = nums
        .iter()
        .copied()
        .filter(|x| *x % 2 == 1)
        .map(|x| x * x)
        .sum();
    assert_eq!(sum_sq, 35);

    let doubled = apply_twice(3, |v| helpers::double(v));
    assert_eq!(doubled, 12);

    let f_val = first_or(&nums, 99);
    assert_eq!(f_val, 1);

    let mut counts: HashMap<String, i32> = HashMap::new();
    *counts.entry(String::from("a")).or_insert(0) += 1;
    counts.entry(String::from("b")).and_modify(|v| *v += 10).or_insert(5);
    assert_eq!(counts["a"], 1);
    assert_eq!(counts["b"], 5);

    let mut pk = nums.iter().copied().peekable();
    let _p0 = pk.peek();
    let _n0 = pk.next();

    let zipped: Vec<(usize, i32)> = vec![10, 20]
        .into_iter()
        .chain(vec![30].into_iter())
        .enumerate()
        .take(3)
        .skip(0)
        .collect::<Vec<_>>();
    assert_eq!(zipped.len(), 3);

    let folded = [1, 2, 3].into_iter().fold(0i32, |acc, x| acc + x);
    assert_eq!(folded, 6);
    assert!(matches!(Some(4), Some(x) if x > 2));
    Ok(())
}
"#;
    assert_ok(src, lib_opts());
}

#[test]
fn module_provider_resolves_helper_module() {
    let mut provider = MemoryModuleProvider::new();
    provider.insert(
        "helper",
        r#"
pub fn helper_slice(s: &str) -> usize {
    s.lines().count()
}

pub fn pure_score(input: String) -> i64 {
    (helper_slice(&input) as i64) * 10
}

pub fn noisy_score(input: String) -> i64 {
    println!("input len = {}", input.len());
    (helper_slice(&input) as i64) * 10
}
"#,
    );

    let main_src = r#"
use tine_std::prelude::*;
use lib::helper::{pure_score, noisy_score, helper_slice};

fn pure_owned(s: String) -> i64 {
    pure_score(s) + 1
}

fn pure_takes_ref(s: &str) -> usize {
    helper_slice(s)
}

fn impure_calls_noisy(s: String) -> i64 {
    noisy_score(s)
}

fn impure_uses_println(s: String) -> usize {
    println!("{s}");
    s.len()
}

fn impure_takes_dir(_d: Dir) -> bool {
    true
}

pub async fn run(cx: Cx) -> Result<()> {
    let text = cx.repo.read_to_string("a.txt").await?;
    let a = pure_owned(text.clone());
    let b = pure_takes_ref(&text);
    let c = impure_calls_noisy(text.clone());
    let d = impure_uses_println(text);
    let e = impure_takes_dir(cx.repo.read_only());
    println!("{a} {b} {c} {d} {e}");
    Ok(())
}
"#;

    let out = check_source_with_provider(main_src, &provider, CheckOptions::all());
    assert!(
        !out.has_errors(),
        "unexpected errors:\n{}",
        out.render("main.rs")
    );

    for name in [
        "pure_owned",
        "lib::helper::pure_score",
        "pure_takes_ref",
        "lib::helper::helper_slice",
        "impure_calls_noisy",
        "impure_uses_println",
        "impure_takes_dir",
        "run",
    ] {
        assert!(
            out.program.functions.iter().any(|f| f.name == name),
            "missing fn {name}"
        );
    }
}

#[test]
fn inline_format_captures_and_specs() {
    let src = r#"
use tine_std::prelude::*;

#[derive(Debug)]
struct Item {
    id: i32,
}

fn fmt_test() -> String {
    let name = "tine";
    let count = 7usize;
    let item = Item { id: 9 };
    let mut buf = String::new();
    let _ = writeln!(&mut buf, "name={name}, count={}, item={item:?}, hex={count:x}", count + 1);
    format!("{name}:{count}:{item:#?}:{}", 123)
}
"#;
    let out = assert_ok(src, lib_opts());
    assert!(!out.program.functions.is_empty());
}

#[test]
fn tine_std_full_surface_and_all_14_macros() {
    let src = r#"
use tine_std::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Status {
    Ready,
    Done,
}

#[derive(Clone, Debug, PartialEq)]
struct Summary {
    label: String,
    count: i64,
}

fn all_14_macros_and_std() -> Result<()> {
    let st = Status::Ready;
    let sum = Summary {
        label: format!("{st:?}"),
        count: 3,
    };
    let mut payload: BTreeMap<String, i64> = BTreeMap::new();
    payload.insert(sum.label.clone(), sum.count);
    let val = tine_std::json::to_json(&payload);
    let pretty = tine_std::json::to_string_pretty(&val);
    let _compact = tine_std::json::to_json_string(&payload);
    let back: BTreeMap<String, i64> = tine_std::json::from_json(&val)?;
    let back2: BTreeMap<String, i64> = tine_std::json::from_json_str(&pretty)?;
    assert_eq!(back, back2);
    assert_ne!(st, Status::Done);
    assert!(matches!(st, Status::Ready));

    let patch = tine_std::diff::unified_diff("a.txt", "b.txt", "a\n", "b\n");
    let _patched = tine_std::diff::apply_patch("a\n", &patch)?;
    let _m = tine_std::path::glob_match("src/**/*.rs", "src/lib.rs");
    let _b1 = tine_std::hash::blake3(b"abc");
    let _b2 = tine_std::hash::blake3_str("abc");
    let _s1 = tine_std::hash::sha256(b"abc");

    let mut out = String::new();
    let _ = write!(&mut out, "{sum:?}");
    let _ = writeln!(&mut out, " done");
    let items = vec![1, 2, 3];
    print!("count={}", items.len());
    println!("ready={out}");
    eprintln!("stderr note");
    if false {
        unreachable!("unreachable branch");
    }
    if false {
        todo!("future work");
    }
    if false {
        panic!("explicit panic");
    }
    Ok(())
}

pub async fn run(cx: Cx) -> Result<()> {
    all_14_macros_and_std()?;
    let handles = vec![
        cx.agents.spawn(Task::new("a")).await?,
        cx.agents.spawn(Task::new("b")).await?,
    ];
    let (_idx, _first_res, _rest) = join_any(handles).await?;
    Ok(())
}
"#;
    assert_ok(src, ok_opts());
}

#[test]
fn cap_profile_positive_wot_wot_ro_local_all_pure() {
    assert_eq!(CheckOptions::default().profile, CapProfile::WOT);
    assert!(CheckOptions::default().require_entrypoint);
    assert_eq!(
        CheckOptions::with_profile(CapProfile::WOT_RO),
        CheckOptions {
            require_entrypoint: true,
            profile: CapProfile::WOT_RO,
        }
    );
    assert_eq!(CheckOptions::local().profile, CapProfile::LOCAL);
    assert_eq!(CheckOptions::all().profile, CapProfile::ALL);

    // Default (`WOT`): allows `cx.vc` (including commit/submit), `work`, `agents`, `judge`,
    // `exec`, `transcript`, `clock`, `rand`.
    let wot_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let repo = cx.vc.repo("acme/app").await?;
    let tree = repo.at("main@tip").await?;
    let bytes = tree.read("src/main.rs").await?;
    let _entries = tree.list("src").await?;
    let _meta = tree.stat("src/main.rs").await?;
    let _diff = tree.diff("main@1", "main@2").await?;
    let _hits = tree.search("fn run", None).await?;
    let _log = tree.log(Some("src/main.rs"), 5).await?;
    let _blame = tree.blame("src/main.rs").await?;
    let _findings = tree.findings("chg-1").await?;
    let _status = tree.status("chg-1").await?;
    let _chk = tree.check("chg-1", true).await?;
    let _ro_tree = tree.read_only();
    let _sub = tree.subdir("src").await?;

    let req = CommitReq {
        base_rev: String::from("rev:0"),
        change_id: String::from("chg-1"),
        expected_change_rev: String::from("rev:0"),
        edits: vec![VcEdit {
            path: String::from("src/main.rs"),
            content: Some(bytes),
        }],
        description: String::from("update"),
    };
    let rev = tree.commit(req).await?;
    let _sub_res = tree.submit(&rev.change_id, &rev.rev_id, false).await?;

    let _t = Task::new("inspect").grant(Grant::Vc {
        repo: String::from("acme/app"),
        rev: Some(String::from("main@tip")),
        root: String::from("src"),
        writable: false,
    });
    cx.work.write("out.txt", "ok").await?;
    let _h = cx.agents.spawn(Task::new("sub")).await?;
    let _v = cx
        .judge
        .ask(
            JsonValue::String(String::from("s")),
            vec![JudgeQuestion::noul("q1", "ok?")],
            None,
        )
        .await?;
    let _vj = cx
        .judge
        .judge(
            JsonValue::String(String::from("s")),
            vec![JudgeQuestion::choice("q2", "mode?", vec![String::from("a")])],
            None,
        )
        .await?;
    let _vn = cx.judge.noul(JsonValue::String(String::from("s")), "ok?", None).await?;
    let _vc = cx
        .judge
        .choice(
            JsonValue::String(String::from("s")),
            "pick",
            vec![String::from("x")],
            None,
        )
        .await?;
    let _vs = cx.judge.score(JsonValue::String(String::from("s")), "rate", None).await?;
    let _cc = cx.judge.check_command("echo ok").await?;
    let _e = cx
        .exec
        .run("echo ok", Some(ExecOpts::new().cwd(".").timeout_ms(5000).env("K", "V")))
        .await?;
    let _eb = cx.exec.bash("echo ok", None).await?;
    let _ee = cx.exec.exec("echo ok", None).await?;
    let mut tr = cx.transcript.read().await?;
    tr.push(TranscriptTurn::new("t1", "user", vec![JsonValue::String(String::from("hi"))]));
    let _pr = cx.transcript.propose_edits(tr).await?;
    let _st = cx.transcript.stats().await?;
    let _now = cx.clock.now().await?;
    let _r = cx.rand.range(0, 10).await?;
    Ok(())
}
"#;
    assert_ok(wot_src, CheckOptions::default());

    // `WOT_RO`: allows `cx.vc.repo(...).at(...).read(...)` and read-only VC queries + standard caps.
    let wot_ro_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let bytes = tree.read("README.md").await?;
    let _list = tree.list("").await?;
    let _stat = tree.stat("README.md").await?;
    let _diff = tree.diff("main@1", "main@2").await?;
    let _search = tree.search("TODO", None).await?;
    let _log = tree.log(None, 10).await?;
    let _blame = tree.blame("README.md").await?;
    let _findings = tree.findings("chg-1").await?;
    let _status = tree.status("chg-1").await?;
    let _chk = tree.check("chg-1", false).await?;
    cx.work.write("len.txt", &format!("{}", bytes.len())).await?;
    let _h = cx.agents.spawn(Task::new("sub")).await?;
    let _now = cx.clock.now().await?;
    let _r = cx.rand.u64().await?;
    Ok(())
}
"#;
    assert_ok(wot_ro_src, CheckOptions::with_profile(CapProfile::WOT_RO));

    // `LOCAL`: allows `cx.repo` and standard caps.
    let local_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let txt = cx.repo.read_to_string("README.md").await?;
    cx.work.write("copy.md", &txt).await?;
    let _h = cx.agents.spawn(Task::new("sub")).await?;
    let _now = cx.clock.now().await?;
    let _r = cx.rand.u64().await?;
    Ok(())
}
"#;
    assert_ok(local_src, CheckOptions::local());

    // `ALL`: allows both `cx.vc` and `cx.repo`.
    let all_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let local_txt = cx.repo.read_to_string("README.md").await?;
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let _vc_bytes = tree.read("README.md").await?;
    cx.work.write("local.md", &local_txt).await?;
    Ok(())
}
"#;
    assert_ok(all_src, CheckOptions::all());

    // `PURE`: allows `cx.clock` and `cx.rand`.
    let pure_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let now = cx.clock.now().await?;
    let pick = cx.rand.range(0, 5).await?;
    println!("{now} {pick}");
    Ok(())
}
"#;
    assert_ok(pure_src, CheckOptions::with_profile(CapProfile::PURE));
}

#[test]
fn p15_owned_map_set_keys_and_borrowed_lookups_pass() {
    let src = r#"
use tine_std::prelude::*;

fn main_like() {
    let mut hm: HashMap<String, i64> = HashMap::new();
    hm.insert("alpha".to_string(), 10);
    assert_eq!(hm.get("alpha"), Some(&10));
    assert_eq!(hm["alpha"], 10);
    assert!(hm.contains_key("alpha"));
    assert_eq!(hm.remove("alpha"), Some(10));

    let mut bm = BTreeMap::new();
    bm.insert("beta".to_string(), 20);
    assert_eq!(bm.get("beta"), Some(&20));

    let mut hs: HashSet<String> = HashSet::new();
    hs.insert("gamma".to_string());
    assert!(hs.contains("gamma"));
    assert!(hs.remove("gamma"));

    let mut bs = BTreeSet::new();
    bs.insert("delta".to_string());
    assert!(bs.contains("delta"));
}
"#;
    assert_ok(src, lib_opts());
}

#[test]
fn p16_explicit_json_value_and_diverging_let_pass() {
    let src = r#"
use tine_std::prelude::*;
use tine_std::json::{from_json, from_json_str};

fn parse_typed(s: &str) -> Result<JsonValue> {
    let v: JsonValue = from_json_str(s)?;
    let _again = from_json::<JsonValue>(&v)?;
    Ok(v)
}

fn diverging_let(flag: bool) -> i64 {
    if flag {
        let _x = return 7;
    }
    42
}
"#;
    assert_ok(src, lib_opts());
}

#[test]
fn p17_ref_auto_deref_arithmetic_and_comparisons() {
    let src = r#"
use tine_std::prelude::*;

fn check_refs(limit: i64, mut n: i64, s: String) -> (bool, i64) {
    let s_ref: &String = &s;
    let lit: &str = "hello";
    let eq1 = s_ref == lit;
    let eq2 = lit == s_ref;
    let eq3 = s == lit;

    let x: i64 = 4;
    let rx: &i64 = &x;
    let rrx: &&i64 = &rx;
    let mut sum = 0i64;
    sum += rx;
    let doubled = rrx * 2 + 1;
    let cmp_ok = rx == 4 && rrx > 1;

    let rmut: &mut i64 = &mut n;
    let rmut_cmp = rmut > 0;
    let rmut_add = rmut + 5;

    let v = vec![1i64, 2, 3, 4];
    let evens: Vec<i64> = (0..limit).filter(|x| x % 2 == 0).collect();
    let found = v.iter().find(|x| *x % 2 == 0);
    let found2 = v.iter().find(|x| x == 2);

    (eq1 && eq2 && eq3 && cmp_ok && rmut_cmp && found.is_some() && found2.is_some() && !evens.is_empty(), sum + doubled + rmut_add)
}
"#;
    let out = assert_ok(src, lib_opts());
    let f = out
        .program
        .functions
        .iter()
        .find(|f| f.name.ends_with("check_refs"))
        .expect("check_refs function lowered");
    let body_debug = format!("{:?}", f.body);
    assert!(
        body_debug.contains("AutoDeref"),
        "expected AutoDeref in CheckedProgram for arithmetic on refs"
    );
}

#[test]
fn p18_f13_string_from_into_and_sort_unstable_pass() {
    let src = r#"
use tine_std::prelude::*;

fn take_fn(items: Vec<&str>, f: fn(&str) -> String) -> Vec<String> {
    items.into_iter().map(f).collect()
}

fn check_idioms() -> (Vec<String>, String, u64, i128, f64, Vec<i64>) {
    let words = vec!["b", "a", "c"];
    let mapped: Vec<String> = words.iter().copied().map(String::from).collect();
    let mapped2 = take_fn(vec!["x", "y"], String::from);

    let s: String = "hello".into();
    let s_id: String = s.clone().into();
    let a: u16 = 7u8.into();
    let b: u64 = a.into();
    let c: u128 = 9u32.into();
    let d: i16 = (-3i8).into();
    let e: i64 = d.into();
    let g: i128 = e.into();
    let f: f64 = 1.5f32.into();
    let same_i: i64 = 12i64.into();

    let mut nums = vec![3i64, 1, 2];
    nums.sort_unstable();
    let mut strs = mapped;
    strs.sort_unstable();

    let _ = (c, s_id, mapped2);
    (strs, s, b + (same_i as u64), g, f, nums)
}
"#;
    let out = assert_ok(src, lib_opts());
    let f = out
        .program
        .functions
        .iter()
        .find(|f| f.name.ends_with("check_idioms"))
        .expect("check_idioms function lowered");
    let body_debug = format!("{:?}", f.body);
    assert!(
        body_debug.contains("\"From::from\""),
        "expected .into() to lower to CallBuiltin \"From::from\", got:\n{body_debug}"
    );
    assert!(
        !body_debug.contains("sort_unstable") && body_debug.contains("method: \"sort\""),
        "expected .sort_unstable() to normalize to MethodTarget::Builtin {{ owner: \"Slice\", method: \"sort\" }}"
    );
    assert!(
        body_debug.contains("\"String::from\""),
        "expected String::from function value to lower cleanly"
    );
}

#[test]
fn phase2a_sort_unstable_by_and_set_algebra_nll_pass() {
    let src = r#"
use tine_std::prelude::*;

fn test_all() -> (Vec<i64>, Vec<i32>, usize) {
    let mut a = vec![3i64, 1, 2];
    a.sort_unstable_by(|x, y| y.cmp(x));
    a.as_mut_slice().sort_unstable_by_key(|x| -(*x));

    let mut s1: HashSet<i32> = HashSet::new();
    let mut s2: HashSet<i32> = HashSet::new();
    s1.insert(1);
    s1.insert(2);
    s2.insert(2);
    s2.insert(3);

    let it = s1.union(&s2).copied();
    let count = it.count();
    // NLL: both sets are mutable again after `it` is consumed
    s1.insert(10);
    s2.insert(20);

    let mut b1: BTreeSet<i32> = BTreeSet::new();
    let b2: BTreeSet<i32> = BTreeSet::new();
    b1.insert(5);
    let collected: Vec<i32> = b1.symmetric_difference(&b2).copied().collect();
    (a, collected, count)
}
"#;
    let out = assert_ok(src, lib_opts());
    let f = out
        .program
        .functions
        .iter()
        .find(|f| f.name.ends_with("test_all"))
        .expect("test_all lowered");
    let body_debug = format!("{:?}", f.body);
    assert!(
        !body_debug.contains("sort_unstable_by")
            && body_debug.contains("method: \"sort_by\"")
            && body_debug.contains("method: \"sort_by_key\""),
        "expected sort_unstable_by/key to normalize to sort_by/sort_by_key, got:\n{body_debug}"
    );
}

#[test]
fn phase2b_box_dyn_fn_positive_inference_and_calls_pass() {
    let src = r#"
use tine_std::prelude::*;

fn takes_cb(cb: Box<dyn Fn(String) -> usize>) -> usize {
    cb(String::from("hello"))
}

fn make_adder(k: i64) -> Box<dyn Fn(i64) -> i64> {
    Box::new(move |x| x + k)
}

fn named_double(x: i64) -> i64 {
    x * 2
}

fn take_once(cb: Box<dyn FnOnce() -> i64>) -> i64 {
    cb()
}

fn take_mut(mut cb: Box<dyn FnMut(i64) -> i64>) -> i64 {
    cb(3) + cb(4)
}

fn upcast_from_fn(f: Box<dyn Fn(i64) -> i64>) -> (Box<dyn FnMut(i64) -> i64>, i64) {
    let f2: Box<dyn Fn(i64) -> i64> = make_adder(10);
    let as_once: Box<dyn FnOnce(i64) -> i64> = f2;
    let r = as_once(5);
    (f, r)
}

fn check_dyn_fn() -> i64 {
    // 1. Expected-type propagation into Box::new(|x| ...) in let, vec!, push, args, return, Some
    let f: Box<dyn Fn(i64) -> i64> = Box::new(|x| x + 1);
    let mut funcs: Vec<Box<dyn Fn(i64) -> i64>> = vec![Box::new(|x| x * 2)];
    let scale = 3i64;
    funcs.push(Box::new(move |x| x + scale));

    let opt: Option<Box<dyn Fn(i64) -> i64>> = Some(Box::new(|x| x - 1));
    let cast_box = Box::new(|x: i64| x + 10) as Box<dyn Fn(i64) -> i64>;

    // 2. Function args, return values, omitted -> (), multi-param, explicit + 'static
    let len_res = takes_cb(Box::new(|s| s.len()));
    let adder = make_adder(7);
    let multi: Box<dyn Fn(i64, i64) -> i64 + 'static> = Box::new(|a, b| a * 10 + b);
    let unit_fn: Box<dyn Fn(i64)> = Box::new(|_x| ());
    unit_fn(1);

    // 3. Bare fn item, constructor fn item, non-capturing closure coerced to fn ptr
    let boxed_named: Box<dyn Fn(i64) -> i64> = Box::new(named_double);
    let boxed_from: Box<dyn Fn(&str) -> String> = Box::new(String::from);
    let plain_ptr: fn(i64) -> i64 = |x| x + 1;
    let lit_static = "abc";
    let cap_static: Box<dyn Fn() -> usize + 'static> = Box::new(move || lit_static.len());

    // 4. Direct, (&*f)(...), (&mut *fm)(...), (*f)(...) calls + FnMut/FnOnce
    let mut acc = 0i64;
    let mut fm: Box<dyn FnMut(i64) -> i64 + 'static> = Box::new(move |d| {
        acc += d;
        acc
    });
    let r_mut1 = (&mut *fm)(5);
    let r_mut2 = (*fm)(6);
    let _ = take_mut(Box::new(|x| x + 1));

    let owned_s = String::from("moved");
    let fo: Box<dyn FnOnce() -> usize + 'static> = Box::new(|| {
        let t = owned_s;
        t.len()
    });
    let r_once = fo();

    let (_, r_up) = upcast_from_fn(Box::new(|x| x + 2));
    let r_up_once = take_once(Box::new(|| 9));

    let mut total = (&*f)(4) + (*f)(5) + adder(1) + multi(2, 3) + boxed_named(4);
    total += boxed_from("ok").len() as i64;
    total += plain_ptr(1) + cap_static() as i64 + cast_box(1);
    total += opt.as_ref().map(|cb| cb(10)).unwrap_or(0);
    total += funcs[0](3) + funcs[1](3);
    total += len_res as i64 + r_mut1 + r_mut2 + r_once as i64 + r_up + r_up_once;
    total
}
"#;
    assert_ok(src, lib_opts());
}

#[test]
fn b1_to_b12_positive_regressions() {
    // B1: cross-module pub access + child reading ancestor private helper
    let b1_src = r#"
use tine_std::prelude::*;

mod inner {
    pub struct PubBox { pub val: i32 }
    pub enum PubChoice { A(i32), B }
    pub type PubInt = i32;
    pub trait PubShow { fn show(&self) -> i32; }
    pub const PUB_VAL: i32 = 7;
    impl PubBox {
        pub fn get(&self) -> i32 { self.val }
    }
    impl PubShow for PubBox {
        fn show(&self) -> i32 { self.val }
    }
    pub fn make_box(v: PubInt) -> PubBox { PubBox { val: v } }
}

mod parent {
    fn secret_val() -> i32 { 42 }
    pub mod child {
        pub fn read_parent() -> i32 { super::secret_val() }
    }
}

use inner::*;

fn use_b1() -> i32 {
    let b = make_box(PUB_VAL);
    let _c = PubChoice::A(b.get());
    b.show() + parent::child::read_parent()
}
"#;
    assert_ok(b1_src, lib_opts());

    // B2 + B5: nested/compound closures + generic FnOnce + FnMut closure calls + ClosureId remapping
    let b2_b5_src = r#"
use tine_std::prelude::*;

fn apply_once<F: FnOnce() -> usize>(f: F) -> usize {
    f()
}

fn make_pair_closures(n: i32) -> (Option<i32>, (i32, i32)) {
    let f = || n + 1;
    let g = || n + 2;
    let opt = Some(|| f() + g());
    let _ = opt.map(|c| c());
    (Some(f()), (f(), g()))
}

fn nested_closures() -> i32 {
    let mut x = 0i32;
    let mut inc = |d: i32| { x += d; x };
    let a = inc(3);
    let b = inc(4);
    let s = String::from("owned");
    let once_res = apply_once(|| s.len());
    let wrapped = Some(|v: i32| v * 2);
    let c = wrapped.map(|cb| cb(a + b)).unwrap_or(0);
    let _ = make_pair_closures(1);
    c + once_res as i32
}
"#;
    let b2_out = assert_ok(b2_b5_src, lib_opts());
    assert!(
        !b2_out.program.closures.is_empty(),
        "expected lowered closures in program"
    );

    // B3: diverging branch keeps init; mutable MaybeInit reassignable; PartialMoved unaffected field
    let b3_src = r#"
struct PairStr { a: String, b: String }

fn b3_ok(cond: bool, p: PairStr) -> (i32, String) {
    let x: i32;
    if cond {
        return (0, p.b);
    } else {
        x = 10;
    }
    let mut y: i32;
    if cond {
        y = 1;
    }
    y = 2;
    let _moved_a = p.a;
    (x + y, p.b)
}
"#;
    assert_ok(b3_src, lib_opts());

    // B4: two-phase borrow v.push(v.len()), shared closure args, scoped container borrow dropped in time
    let b4_src = r#"
use tine_std::prelude::*;

fn pair_fn<A: Fn() -> usize, B: Fn() -> usize>(a: A, b: B) -> usize {
    a() + b()
}

fn b4_ok() -> usize {
    let mut v = vec![10usize, 20];
    v.push(v.len());
    let shared_caps = pair_fn(|| v.len(), || v.len());
    let x = 5i32;
    let y = {
        let mut refs = Vec::new();
        refs.push(&x);
        refs.len()
    };
    let mut z = x;
    z += 1;
    v.len() + shared_caps + y + (z as usize)
}
"#;
    assert_ok(b4_src, lib_opts());

    // B5: uncalled generic template with concrete structs before it
    let b5_src = r#"
struct ConcreteFirst { x: i32 }
struct GenericWrap<T> { inner: T }
enum GenericChoice<T> { One(T), Two(T) }

fn uncalled_generic<T>(w: GenericWrap<T>, c: GenericChoice<T>) -> T {
    let GenericWrap { inner } = w;
    let _ = inner;
    match c {
        GenericChoice::One(v) => v,
        GenericChoice::Two(v) => v,
    }
}

fn run_concrete() -> i32 {
    let cf = ConcreteFirst { x: 1 };
    cf.x
}
"#;
    assert_ok(b5_src, lib_opts());

    // B6: asymmetric `!` and loop tails
    let b6_src = r#"
fn diverging_if(c: bool) -> i32 {
    if c { return 99; } else { 1 }
}

fn diverging_match(b: bool) -> i32 {
    match b {
        true => panic!("boom"),
        false => 7,
    }
}

fn loop_unit_tails(mut i: i32) {
    loop {
        if i <= 0 {
            break;
        }
        i -= 1;
    }
    while i < 3 {
        i += 1;
        continue;
    }
    if i > 0 {
        return;
    }
}
"#;
    assert_ok(b6_src, lib_opts());

    // B7: TineJson f32/f64 + HashMap<String, V>, &mut Iter: Iterator, From<Vec<String>> for Value, generic From
    let b7_src = r#"
use tine_std::prelude::*;
use tine_std::json::{to_json, Value};

struct Wrap<T>(T);
impl<T> From<T> for Wrap<T> {
    fn from(v: T) -> Wrap<T> { Wrap(v) }
}

fn iter_sum<I: Iterator<Item = i32>>(it: I) -> i32 {
    let mut total = 0i32;
    for v in it {
        total += v;
    }
    total
}

fn b7_ok() -> Result<Value> {
    let _j32 = to_json(&1.5f32);
    let _j64 = to_json(&2.5f64);
    let mut hm: HashMap<String, i64> = HashMap::new();
    hm.insert(String::from("k"), 42);
    let _jmap = to_json(&hm);
    let _jvec: Value = vec![String::from("a"), String::from("b")].into();
    let _w: Wrap<i32> = Wrap::from(5i32);
    let _w2: Wrap<String> = String::from("hi").into();

    let mut it = 0..4i32;
    let _s1 = iter_sum(&mut it);
    for _rem in &mut it {}
    Ok(Value::Null)
}
"#;
    assert_ok(b7_src, lib_opts());

    // B8: unified_diff_file, unified_diff_bytes, std::future::{Future, IntoFuture}
    let b8_src = r#"
use tine_std::prelude::*;
use tine_std::diff::{unified_diff_file, unified_diff_bytes};
use std::future::*;

fn check_future_bound<F: Future<Output = i32>>(_f: F) {}
fn check_into_future<F: IntoFuture<Output = Result<Report>>>(_f: F) {}

fn b8_diff_ok() -> String {
    let a = unified_diff_file(Some("hi\n"), Some("bye\n"), "a.txt");
    let b = unified_diff_bytes(Some(b"hi"), Some(b"bye"), "b.bin");
    format!("{a}{b}")
}
"#;
    assert_ok(b8_src, lib_opts());

    // B9: no InferTy::Error in builtins().free_fns
    for (name, sig) in &tine_check::types::builtins().free_fns {
        fn has_err(ty: &tine_check::types::InferTy) -> bool {
            use tine_check::types::InferTy;
            match ty {
                InferTy::Error => true,
                InferTy::Vec(t)
                | InferTy::Option(t)
                | InferTy::Box(t)
                | InferTy::Future(t)
                | InferTy::Slice(t) => has_err(t),
                InferTy::Result { ok, err } => has_err(ok) || has_err(err),
                InferTy::Tuple(ts) => ts.iter().any(has_err),
                _ => false,
            }
        }
        assert!(
            !sig.params.iter().any(has_err) && !has_err(&sig.ret_ty),
            "free_fns[{name}] unexpectedly contains InferTy::Error: {:?}",
            sig
        );
    }

    // B10: CapStruct (Metadata { .. }), fixed [T; N] patterns, tuple `..` rest patterns
    let b10_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let meta = cx.repo.metadata("foo.txt").await?;
    let Metadata { is_file, .. } = meta;
    let meta2 = cx.repo.metadata("bar.txt").await?;
    let m2 = match meta2 {
        Metadata { .. } => 1,
    };
    let arr: [i32; 3] = [1, 2, 3];
    let [first, _mid, last] = arr;
    let sum_match = match arr {
        [0, ..] => 0,
        [a, .., b] => a + b,
    };
    let tup = (true, String::from("skip"), 42i32, 9i32);
    let (flag, .., tail) = tup;
    let tup2 = (true, String::from("b"), 42i32, 9i32);
    let tup_m = match tup2 {
        (true, .., v) => v,
        (false, .., v) => -v,
    };
    let slice: &[i32] = &arr;
    let [..] = slice;
    if is_file && flag {
        println!("{} {} {} {} {}", m2, first + last, sum_match, tail, tup_m);
    }
    Ok(())
}
"#;
    assert_ok(b10_src, CheckOptions::local());

    // B11: Vec::<_>::new(), generic trait default method, specialized inherent impls, forward type alias
    let b11_src = r#"
use tine_std::prelude::*;

type AliasFirst = AliasSecond;
type AliasSecond = Vec<i32>;

trait Transformer<T> {
    fn pass(&self, v: T) -> T { v }
}

struct Holder<T>(T);
impl<T> Holder<T> {
    fn make(v: T) -> Self { Holder(v) }
}
impl Transformer<i32> for Holder<i32> {}
impl<U> Transformer<U> for Holder<Option<U>> {}

impl Holder<String> {
    fn specialized(&self) -> usize { self.0.len() }
}
impl Holder<Vec<i32>> {
    fn specialized(&self) -> usize { self.0.len() }
}

fn b11_ok() -> usize {
    let mut v: AliasFirst = Vec::<_>::new();
    v.push(10);
    let h_int = Holder::make(5i32);
    let _ = h_int.pass(12);
    let h_opt = Holder::make(Some(3i32));
    let _ = h_opt.pass(Some(4i32));
    let h_str = Holder::make(String::from("abc"));
    let h_vec = Holder::make(v);
    h_str.specialized() + h_vec.specialized()
}
"#;
    assert_ok(b11_src, lib_opts());

    // B12: qualified builtin macros, Box::<dyn Trait>::new, local `use inner::*;`, valid format specs
    let b12_src = r#"
use tine_std::prelude::*;

mod local_items {
    pub trait Greeter { fn greet(&self) -> i32; }
    pub struct Hello;
    impl Greeter for Hello {
        fn greet(&self) -> i32 { 7 }
    }
}

use local_items::*;

fn b12_ok() -> i32 {
    let b = Box::<dyn Greeter>::new(Hello);
    let v = tine_std::prelude::vec![1, 2, 3];
    std::println!("{:?} {:>5.2}", v, 1.5f64);
    core::assert_eq!(v.len(), 3);
    b.greet()
}
"#;
    assert_ok(b12_src, lib_opts());
}


