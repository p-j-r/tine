use std::time::Instant;
use tine_check::{
    CapProfile, CheckOptions, MemoryModuleProvider, check_source, check_source_with_provider,
};

fn lib_opts() -> CheckOptions {
    CheckOptions {
        require_entrypoint: false,
        ..CheckOptions::default()
    }
}

fn local_lib_opts() -> CheckOptions {
    CheckOptions {
        require_entrypoint: false,
        ..CheckOptions::local()
    }
}

fn entry_opts() -> CheckOptions {
    CheckOptions::default()
}

fn assert_has_code(src: &str, expected_code: &str) {
    let out = check_source(src, lib_opts());
    assert!(
        out.diagnostics.iter().any(|d| d.code == expected_code),
        "expected diagnostic {expected_code}, got:\n{}",
        out.render("reject.rs")
    );
}

fn assert_has_error(src: &str) {
    let out = check_source(src, lib_opts());
    assert!(
        out.has_errors(),
        "expected at least one error for:\n{src}"
    );
}

#[test]
fn t1_lint_rules_t0001_through_t0015() {
    // T0001: unsafe block, unsafe fn, unsafe trait, unsafe impl, union
    assert_has_code("fn f() { unsafe { let _x = 1; } }", "T0001");
    assert_has_code("unsafe fn f() {}", "T0001");
    assert_has_code("unsafe trait T {}", "T0001");
    assert_has_code("struct S; unsafe trait T {} unsafe impl T for S {}", "T0001");
    assert_has_code("union U { a: i32, b: f32 }", "T0001");

    // T0002: explicit lifetime params and for<'a>
    assert_has_code("fn f<'a>(s: &'a str) -> &'a str { s }", "T0002");
    assert_has_code("struct S<'a> { x: &'a str }", "T0002");
    assert_has_code("fn f(cb: for<'a> fn(&'a str)) { let _ = cb; }", "T0002");

    // T0003: references inside struct or enum definitions
    assert_has_code("struct Bad { s: &str }", "T0003");
    assert_has_code("enum BadE { A(Vec<&str>) }", "T0003");

    // T0004: raw pointers
    assert_has_code("fn f(p: *const u8) { let _ = p; }", "T0004");
    assert_has_code("fn f(p: *mut u8) { let _ = p; }", "T0004");
    assert_has_code("fn f() { let x = 1; let _p = &raw const x; }", "T0004");
    assert_has_code("fn f() { let mut x = 1; let _p = &raw mut x; }", "T0004");

    // T0005: forbidden std & tine_std::fs paths with helpful profile-aware replacements
    for (src, wot_needle, local_needle) in [
        (
            "fn f() { let _ = std::fs::read_to_string(\"x\"); }",
            "cx.vc.repo(...).at(...).read(...)",
            "cx.repo",
        ),
        (
            "fn f() { let _ = tine_std::fs::read_to_string(\"x\"); }",
            "cx.vc",
            "cx.repo",
        ),
        ("use tine_std::host;", "cx.vc", "cx.repo"),
        ("use std::env;", "cx.vc", "cx.repo"),
        ("use std::io;", "cx.vc", "cx.repo"),
    ] {
        let wot_out = check_source(src, lib_opts());
        assert!(
            wot_out
                .diagnostics
                .iter()
                .any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains(wot_needle)),
            "expected T0005 help containing `{wot_needle}` under WOT for `{src}`, got:\n{}",
            wot_out.render("wot.rs")
        );
        let local_out = check_source(src, local_lib_opts());
        assert!(
            local_out
                .diagnostics
                .iter()
                .any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains(local_needle)),
            "expected T0005 help containing `{local_needle}` under LOCAL for `{src}`, got:\n{}",
            local_out.render("local.rs")
        );
    }
    assert_has_code("use std::time::Instant;", "T0005");
    assert_has_code("use std::net::TcpStream;", "T0005");
    assert_has_code("use std::process::Command;", "T0005");
    assert_has_code("use std::thread;", "T0005");
    assert_has_code("use std::sync::mpsc;", "T0005");
    let hm_out = check_source("use std::collections::HashMap;", lib_opts());
    assert!(hm_out.diagnostics.iter().any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains("tine_std::collections::HashMap")));
    assert_has_code("use std::collections::HashSet;", "T0005");
    assert_has_code("use std::ptr;", "T0005");

    // T0006: Arc, Mutex, RwLock, atomics, UnsafeCell (threads/atomics remain forbidden)
    assert_has_code("fn f() { let _ = Arc::new(1); }", "T0006");
    assert_has_code("fn f() { let _ = UnsafeCell::new(1); }", "T0006");
    assert_has_code("fn f() { let _ = Mutex::new(1); }", "T0006");
    assert_has_code("fn f() { let _ = RwLock::new(1); }", "T0006");
    assert_has_code("fn f() { let _ = AtomicUsize::new(0); }", "T0006");

    // B4 address-exposure rejections: Rc::as_ptr, {:p}, raw pointer cast
    assert_has_code(
        "use std::rc::Rc; fn f() { let r = Rc::new(1); let _ = Rc::as_ptr(&r); }",
        "T0004",
    );
    assert_has_code(
        "use std::rc::Rc; fn f() { let r = Rc::new(1); let _ = format!(\"{:p}\", r); }",
        "T0110",
    );
    assert_has_code("fn f() { let x = 1; let _ = &x as *const i32; }", "T0004");

    // T0007: extern blocks, extern fn, extern crate, static mut
    assert_has_code("extern \"C\" { fn puts(s: *const u8); }", "T0007");
    assert_has_code("extern \"C\" fn f() {}", "T0007");
    assert_has_code("extern crate serde;", "T0007");
    assert_has_code("static mut COUNTER: i32 = 0;", "T0007");

    // T0008: user macros and unknown macro calls
    assert_has_code("macro_rules! my_mac { () => {} }", "T0008");
    assert_has_code("fn f() { dbg!(42); }", "T0008");
    assert_has_code("fn f() { eprint!(\"hi\"); }", "T0008");

    // T0009: disallowed attributes
    assert_has_code("#[derive(Serialize)] struct S { x: i32 }", "T0009");
    let display_derive_src = r#"
use tine_std::prelude::*;

#[derive(Debug, Display)]
enum Color { Red, Green }

pub async fn run(_cx: Cx) -> Result<()> {
    println!("{}", Color::Red);
    Ok(())
}
"#;
    let display_out = check_source(display_derive_src, entry_opts());
    assert!(
        display_out
            .diagnostics
            .iter()
            .any(|d| d.code == "T0009" && d.help.as_deref().unwrap_or("").contains("no `Display` derive")),
        "expected T0009 with Display help text, got:\n{}",
        display_out.render("display_derive.rs")
    );
    assert_has_code("#[test] fn f() {}", "T0009");
    assert_has_code("#[cfg(target_os = \"linux\")] fn f() {}", "T0009");
    assert_has_code("#[repr(C)] struct R { x: i32 }", "T0009");
    assert_has_code("#[no_mangle] fn nm() {}", "T0009");
    assert_has_code("#[export_name = \"foo\"] fn en() {}", "T0009");
    assert_has_code("#[path = \"other.rs\"] mod sub {}", "T0009");
    let deny_out = check_source("#[deny(unused)] fn d() { let x = 1; }", lib_opts());
    assert!(
        deny_out.diagnostics.iter().any(|d| d.code == "T0009" && d.help.as_deref().unwrap_or("").contains("errors")),
        "expected T0009 for #[deny(unused)] explaining warnings->errors, got:\n{}",
        deny_out.render("deny.rs")
    );
    let forbid_out = check_source("#[forbid(unused)] fn fb() {}", lib_opts());
    assert!(
        forbid_out.diagnostics.iter().any(|d| d.code == "T0009" && d.help.as_deref().unwrap_or("").contains("errors")),
        "expected T0009 for #[forbid(unused)], got:\n{}",
        forbid_out.render("forbid.rs")
    );
    let tc_out = check_source("#[track_caller] fn tc() {}", lib_opts());
    assert!(
        tc_out.diagnostics.iter().any(|d| d.code == "T0009" && d.help.as_deref().unwrap_or("").contains("panic")),
        "expected T0009 for #[track_caller], got:\n{}",
        tc_out.render("track_caller.rs")
    );

    // T0010: external crate paths
    assert_has_code("use serde::Deserialize;", "T0010");
    assert_has_code("fn f() { let _ = tokio::spawn(1); }", "T0010");

    // T0011: .await in sync closures/fn, gen fn/blocks
    assert_has_code("async fn f() { let v = vec![1]; let _ = v.iter().map(|x| foo(x).await); } async fn foo(_x: &i32) -> i32 { 1 }", "T0011");
    assert_has_code("fn f() { let _ = bar().await; } async fn bar() -> i32 { 1 }", "T0011");
    assert_has_code("async fn f() { let _ = || { bar().await }; } async fn bar() -> i32 { 1 }", "T0011");
    assert_has_code("gen fn f() -> i32 { 1 }", "T0011");
    assert_has_code("fn f() { let _ = gen { 1 }; }", "T0011");

    // T0012: const generics & disallowed impl Trait
    assert_has_code("struct Buf<const N: usize> { a: i32 }", "T0012");
    assert_has_code("pub fn bad() -> impl Iterator<Item = i32> { vec![1].into_iter() }", "T0012");
    assert_has_code("fn bad() -> impl std::fmt::Debug { 1 }", "T0012");

    // T0013: returning references from free functions or by-value self methods
    assert_has_code("fn bad(s: &str) -> &str { s }", "T0013");
    assert_has_code("fn bad_opt(s: &str) -> Option<&str> { Some(s) }", "T0013");
    assert_has_code("struct S { v: String } impl S { fn bad(self) -> &str { &self.v } }", "T0013");

    // T0014 / T0015: unsupported modifiers / auto traits / external mod / ?Trait bounds
    assert_has_code("auto trait A {}", "T0014");
    assert_has_code("mod external_file;", "T0014");
    assert_has_code("fn f<T: ?Sized>(_x: &T) {}", "T0015");
}

#[test]
fn borrow_checker_t0201_through_t0205() {
    // T0201: use after move
    assert_has_code(
        r#"
fn take(s: String) { let _ = s; }
fn f() {
    let s = String::from("abc");
    take(s);
    let _ = s.len();
}
"#,
        "T0201",
    );

    // T0201: use after move in loop iteration
    assert_has_code(
        r#"
fn take(s: String) { let _ = s; }
fn f() {
    let s = String::from("abc");
    for _ in 0..3 {
        take(s);
    }
}
"#,
        "T0201",
    );

    // T0202: conflicting &mut borrow with active & borrow
    assert_has_code(
        r#"
fn f() {
    let mut v = vec![1, 2, 3];
    let first = &v[0];
    v.push(4);
    println!("{first}");
}
"#,
        "T0202",
    );

    // T0202: double mutable borrow
    assert_has_code(
        r#"
fn f() {
    let mut x = 10;
    let a = &mut x;
    let b = &mut x;
    *a += 1;
    *b += 1;
}
"#,
        "T0202",
    );

    // T0203: borrow cannot outlive inner scope
    assert_has_code(
        r#"
fn f() {
    let r: &i32;
    {
        let x = 42;
        r = &x;
    }
    println!("{r}");
}
"#,
        "T0203",
    );

    // T0204: mutating immutable binding and mutating through &T
    assert_has_code("fn f() { let x = 1; x = 2; }", "T0204");
    assert_has_code("fn f(r: &i32) { *r = 2; }", "T0204");
    assert_has_code("fn f() { let v = vec![1]; v.push(2); }", "T0204");

    // T0205: Q2 &self method returning reference not rooted in self
    assert_has_code(
        r#"
struct Holder { name: String }
impl Holder {
    fn bad(&self, other: &str) -> &str {
        other
    }
}
"#,
        "T0205",
    );
    assert_has_code(
        r#"
struct Holder { name: String }
impl Holder {
    fn bad_local(&self) -> &str {
        let local = String::from("x");
        &local
    }
}
"#,
        "T0205",
    );
}

#[test]
fn exhaustiveness_and_refutability_errors() {
    // Non-exhaustive bool
    assert_has_code(
        "fn f(b: bool) -> i32 { match b { true => 1 } }",
        "T0120",
    );
    // Non-exhaustive Option
    assert_has_code(
        "fn f(o: Option<i32>) -> i32 { match o { Some(x) => x } }",
        "T0120",
    );
    // Non-exhaustive Result
    assert_has_code(
        "fn f(r: std::result::Result<i32, i32>) -> i32 { match r { Ok(x) => x } }",
        "T0120",
    );
    // Non-exhaustive enum
    assert_has_code(
        "enum E { A, B, C } fn f(e: E) -> i32 { match e { E::A => 1, E::B => 2 } }",
        "T0120",
    );
    // Guarded arm does not count toward exhaustiveness
    assert_has_code(
        "fn f(b: bool) -> i32 { match b { true if true => 1, false => 0 } }",
        "T0120",
    );
    // Refutable let binding
    assert_has_code("fn f(o: Option<i32>) { let Some(x) = o; let _ = x; }", "T0121");
}

#[test]
fn rustc_parity_type_and_format_rejections() {
    // String + String rejected by rustc
    assert_has_error("fn f() { let _ = String::from(\"a\") + String::from(\"b\"); }");
    // &str + &str rejected by rustc
    assert_has_error("fn f() { let _ = \"a\" + \"b\"; }");
    // Indexing str by integer rejected by rustc
    assert_has_error("fn f(s: &str) { let _ = s[0]; }");
    // Negating unsigned integer rejected by rustc
    assert_has_error("fn f() { let x: u32 = -1; let _ = x; }");
    // Overflowing u8 literal rejected by rustc
    assert_has_error("fn f() { let x: u8 = 300; let _ = x; }");
    // Passing String where &str expected rejected by rustc
    assert_has_error("fn takes_str(_s: &str) {} fn f() { takes_str(String::from(\"a\")); }");
    // Non-diverging let ... else rejected by rustc
    assert_has_error("fn f(o: Option<i32>) -> i32 { let Some(x) = o else { 0 }; x }");
    // Missing variable in format capture
    assert_has_code("fn f() { println!(\"{missing}\"); }", "T0112");
    // Non-Debug struct in {:?}
    assert_has_error("struct NoDbg { x: i32 } fn f() { let v = NoDbg { x: 1 }; println!(\"{v:?}\"); }");
    // Copy without Clone
    assert_has_code("#[derive(Copy)] struct S { x: i32 }", "T0108");
    // Eq on f64 field
    assert_has_error("#[derive(PartialEq, Eq)] struct S { x: f64 }");
    // Non-object-safe dyn Trait
    assert_has_code("trait Bad { fn make() -> Self; } fn f(_x: Box<dyn Bad>) {}", "T0109");
    // 2-arg Result when tine_std::prelude::* shadows std Result
    assert_has_error("use tine_std::prelude::*; fn f() -> Result<i32, String> { Ok(1) }");
}

#[test]
fn entrypoint_validation_and_module_provider_errors() {
    let out = check_source("use tine_std::prelude::*; pub fn helper() {}", entry_opts());
    assert!(out.diagnostics.iter().any(|d| d.code == "T0130"));

    let out_sync = check_source("use tine_std::prelude::*; pub fn run(_cx: Cx) -> Result<()> { Ok(()) }", entry_opts());
    assert!(out_sync.diagnostics.iter().any(|d| d.code == "T0130"));

    // Missing lib module
    let out_missing = check_source("use lib::missing::foo; fn main_like() { foo(); }", lib_opts());
    assert!(out_missing.diagnostics.iter().any(|d| d.code == "T0103"));

    // Lint error inside lib module propagates cleanly
    let provider = MemoryModuleProvider::new().with_module("bad", "pub fn boom() { unsafe { let _ = 1; } }");
    let out_lib_err = check_source_with_provider(
        "use lib::bad::boom; fn call_it() { boom(); }",
        &provider,
        lib_opts(),
    );
    assert!(out_lib_err.diagnostics.iter().any(|d| d.code == "T0001"));
}

#[test]
fn deterministic_diagnostic_sorting_and_rendering() {
    let src = "fn f() {\n    let a = *const u8;\n    unsafe { let x = 1; }\n}\nfn g<'a>(x: &'a str) -> &'a str { x }\n";
    let bad = "fn f() {\n    let _p: *const u8 = 0 as *const u8;\n    unsafe { let _ = 1; }\n}\nfn g<'a>(s: &'a str) -> &'a str { s }\n";
    let _ = src;
    let out1 = check_source(bad, lib_opts());
    let out2 = check_source(bad, lib_opts());
    assert_eq!(out1.diagnostics, out2.diagnostics);
    let rendered = out1.render("sample.rs");
    assert!(rendered.contains("error[T0004]:"));
    assert!(rendered.contains(" --> sample.rs:"));
    assert!(rendered.contains("  = help: "));
    // Verify sorted by (span.start, span.end, code)
    for w in out1.diagnostics.windows(2) {
        assert!(
            (w[0].span.start, w[0].span.end, &w[0].code)
                <= (w[1].span.start, w[1].span.end, &w[1].code)
        );
    }
}

#[test]
fn performance_200_line_program_under_10ms() {
    // Build a realistic ~220-line Tine program exercising structs, enums, traits, generics,
    // closures, iterators, cx capabilities, json, regex, diff, path, hash, and pure helpers.
    let mut src = String::from(
        r#"use tine_std::prelude::*;
use tine_std::diff::DiffTag;

#[derive(Clone, Debug, PartialEq)]
struct Finding {
    file: String,
    line_num: usize,
    severity: Severity,
    message: String,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Severity {
    Low,
    Medium,
    High,
}

trait Scorable {
    fn weight(&self) -> i64;
}

impl Scorable for Severity {
    fn weight(&self) -> i64 {
        match self {
            Severity::Low => 1,
            Severity::Medium => 5,
            Severity::High => 20,
        }
    }
}

impl Finding {
    fn file_name(&self) -> &str {
        &self.file
    }

    fn summary_line(&self) -> String {
        format!("[{:?}] {}:{}: {}", self.severity, self.file, self.line_num, self.message)
    }
}

fn non_empty_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(|l| l.trim()).filter(|l| !l.is_empty())
}

fn score_findings(findings: Vec<Finding>) -> i64 {
    findings.iter().map(|f| f.severity.weight()).sum()
}

fn dedup_sorted<T: Ord + Clone>(items: &[T]) -> Vec<T> {
    let mut set: BTreeSet<T> = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if set.insert(item.clone()) {
            out.push(item.clone());
        }
    }
    out
}
"#,
    );

    src.push_str(
        r#"
#[derive(Clone, Debug)]
struct AuditPolicy {
    min_severity: i64,
    max_findings: usize,
    include_sha: bool,
}

impl AuditPolicy {
    fn strict() -> Self {
        Self {
            min_severity: 5,
            max_findings: 100,
            include_sha: true,
        }
    }

    fn allows(&self, sev: &Severity) -> bool {
        sev.weight() >= self.min_severity
    }
}

fn format_policy_line(pol: &AuditPolicy, total: i64) -> String {
    if pol.include_sha {
        format!("min={} cap={} total={total}", pol.min_severity, pol.max_findings)
    } else {
        format!("total={total}")
    }
}
"#,
    );

    // Pad with realistic helper functions and checks to exceed 200 lines cleanly.
    for i in 0..9 {
        src.push_str(&format!(
            r#"
fn helper_compute_{i}(vals: &[i64], bias: i64) -> i64 {{
    let mut acc = bias;
    for v in vals {{
        acc += *v;
    }}
    acc
}}
"#
        ));
    }

    src.push_str(
        r#"
pub async fn run(cx: Cx) -> Result<()> {
    let files: Vec<String> = cx.repo.glob("src/**/*.rs").await?;
    let re = Regex::new(r"(SELECT|INSERT|UPDATE|DELETE)\s+")?;
    let mut findings: Vec<Finding> = Vec::new();
    let mut handles = Vec::new();

    for f in &files {
        let norm = tine_std::path::normalize(f)?;
        let text = cx.repo.read_to_string(&norm).await?;
        let digest = tine_std::hash::sha256_str(&text);
        let mut line_no = 0usize;
        for line in non_empty_lines(&text) {
            line_no += 1;
            if re.is_match(line) {
                findings.push(Finding {
                    file: norm.clone(),
                    line_num: line_no,
                    severity: Severity::High,
                    message: format!("query match (sha={})", &digest[..8]),
                });
            }
        }
        let cap = cx.repo.file(&norm).await?.read_only();
        let task = Task::new(format!("Inspect {norm}")).budget_microusd(100_000).grant(cap);
        handles.push(cx.agents.spawn(task).await?);
    }

    let reports = join_all(handles).await;
    for rep in &reports {
        if let Ok(r) = rep {
            println!("report={}", r.summary());
        }
    }

    let lines = tine_std::diff::diff_lines("a\nb\n", "a\nc\n");
    let mut changes = 0usize;
    for dl in &lines {
        if dl.tag != DiffTag::Equal {
            changes += 1;
        }
    }

    let _dedup = dedup_sorted(&files);
    let pol = AuditPolicy::strict();
    let kept = findings.iter().filter(|f| pol.allows(&f.severity)).count();
    let total_score = score_findings(findings);
    let _p_line = format_policy_line(&pol, total_score);
    let h0 = helper_compute_0(&[1, 2, 3], 10);
    let _out = format!("score={total_score} kept={kept} changes={changes} h0={h0}");
    cx.work.write("audit.txt", &_out).await?;
    Ok(())
}
"#,
    );

    assert!(src.lines().count() >= 200, "test program must be >= 200 lines");

    // Warm up OnceLock builtin registry once (simulating persistent checker/CLI process)
    let warm = check_source(&src, CheckOptions::all());
    assert!(!warm.has_errors(), "{}", warm.render("perf.rs"));

    let runs = 5;
    let start = Instant::now();
    for _ in 0..runs {
        let out = check_source(&src, CheckOptions::all());
        assert!(!out.has_errors());
        assert!(!out.program.functions.is_empty());
    }
    let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / (runs as f64);
    eprintln!(
        "200+ line ({} lines) check_source avg: {avg_ms:.2} ms",
        src.lines().count()
    );
    let limit_ms = if cfg!(debug_assertions) { 50.0 } else { 10.0 };
    assert!(
        avg_ms < limit_ms,
        "checking a 200+ line program took {avg_ms:.2} ms (limit: {limit_ms:.1} ms)"
    );
}

#[test]
fn rust_195_to_1100_excluded_features_and_rejections() {
    // Non-deterministic floating-point algebraic operations (Rust 1.98)
    assert_has_code("fn f(x: f32, y: f32) -> f32 { x.algebraic_add(y) }", "T0006");
    assert_has_code("fn f(x: f64, y: f64) -> f64 { x.algebraic_sub(y) }", "T0006");
    assert_has_code("fn f(x: f64, y: f64) -> f64 { x.algebraic_mul(y) }", "T0006");
    assert_has_code("fn f(x: f32, y: f32) -> f32 { x.algebraic_div(y) }", "T0006");
    assert_has_code("fn f(x: f64, y: f64) -> f64 { x.algebraic_rem(y) }", "T0006");

    // Excluded conditional / debug macros (Rust 1.95)
    assert_has_code("fn f() -> i32 { cfg_select! { unix => 1, _ => 2 } }", "T0008");
    assert_has_code("fn f(x: Option<i32>) { debug_assert_matches!(x, Some(_)); }", "T0008");

    // Excluded unsafe naked functions, C-variadics, allocator API, raw size_of_val_raw
    assert_has_error("#[unsafe(naked)] fn f() {}");
    assert_has_code("fn f(_a: i32, ...) {}", "T0014");
    assert_has_code("use std::alloc::Allocator; fn f() {}", "T0005");
    assert_has_code("use std::mem::size_of_val_raw; fn f() {}", "T0005");

    // assert_matches! does not accept `if let` guards (matches rustc 1.100.1)
    assert_has_error("fn f(x: Option<i32>, y: Option<i32>) { assert_matches!(x, Some(a) if let Some(_) = y); }");

    // `Result<T, !>?` into `Result<U, E>` where `E != !` (no From<!> in rustc 1.100.1)
    assert_has_code(
        "fn helper() -> Result<i32, !> { Ok(1) }\nfn f() -> Result<i32, i32> { let x = helper()?; Ok(x) }",
        "T0105",
    );

    // Non-chain `let` expression outside `if`/`while`/match-guard `&&` chains
    assert_has_error("fn f(x: Option<i32>) -> bool { let _ = (let Some(v) = x); v > 0 }");
    assert_has_error("fn f(x: Option<i32>) -> bool { if true || let Some(v) = x { v > 0 } else { false } }");
}

fn assert_t0110_only(src: &str, opts: CheckOptions, msg_needle: &str, help_needle: &str) {
    let out = check_source(src, opts);
    assert!(
        out.diagnostics.iter().any(|d| d.code == "T0110"),
        "expected T0110 under profile {:?}, got:\n{}",
        opts.profile,
        out.render("cap.rs")
    );
    assert_eq!(
        out.diagnostics.len(),
        1,
        "expected single T0110 without cascading errors under profile {:?}, got:\n{}",
        opts.profile,
        out.render("cap.rs")
    );
    let d = &out.diagnostics[0];
    assert!(
        d.message.contains(msg_needle),
        "expected T0110 message containing `{msg_needle}`, got: {}",
        d.message
    );
    assert!(
        d.help.as_deref().unwrap_or("").contains(help_needle),
        "expected T0110 help containing `{help_needle}`, got: {:?}",
        d.help
    );
}

#[test]
fn capability_profile_rejections_t0110_and_profile_threaded_lint() {
    // Default (`WOT`): rejects `cx.repo` with `T0110` (and via auto-deref `&cx.repo` / closure).
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _s = cx.repo.read_to_string("a.txt").await?;
    Ok(())
}
"#,
        CheckOptions::default(),
        "cx.repo",
        "--profile local",
    );
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let f = || (&cx).repo.read_only();
    let _ = f();
    Ok(())
}
"#,
        CheckOptions::default(),
        "cx.repo",
        "cx.vc",
    );

    // Unknown field on `Cx` still yields `T0101`, never `T0110`.
    let unknown_cx = check_source(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.nonexistent;
    Ok(())
}
"#,
        CheckOptions::default(),
    );
    assert!(unknown_cx.diagnostics.iter().any(|d| d.code == "T0101"));
    assert!(!unknown_cx.diagnostics.iter().any(|d| d.code == "T0110"));

    // `WOT_RO`: rejects `cx.repo`, `VcTree::commit`, and `VcTree::submit` with `T0110`.
    let wot_ro = CheckOptions::with_profile(CapProfile::WOT_RO);
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _s = cx.repo.read_to_string("a.txt").await?;
    Ok(())
}
"#,
        wot_ro,
        "cx.repo",
        "--profile local",
    );
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let req = CommitReq {
        base_rev: String::from("r0"),
        change_id: String::from("c1"),
        expected_change_rev: String::from("r0"),
        edits: vec![],
        description: String::from("d"),
    };
    let _rev = tree.commit(req).await?;
    Ok(())
}
"#,
        wot_ro,
        "VcTree::commit",
        "wot-ro",
    );
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("acme/app").await?.at("main@tip").await?;
    let _sub = tree.submit("c1", "r1", false).await?;
    Ok(())
}
"#,
        wot_ro,
        "VcTree::submit",
        "wot-ro",
    );
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
async fn helper(tree: &VcTree) -> Result<SubmitStatus> {
    tree.submit("c1", "r1", false).await
}
pub async fn run(_cx: Cx) -> Result<()> {
    Ok(())
}
"#,
        wot_ro,
        "VcTree::submit",
        "wot",
    );

    // `LOCAL`: rejects `cx.vc` with `T0110`.
    assert_t0110_only(
        r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _r = cx.vc.repo("acme/app").await?;
    Ok(())
}
"#,
        CheckOptions::local(),
        "cx.vc",
        "--profile wot",
    );

    // `PURE`: rejects `cx.vc`, `cx.repo`, `cx.work`, `cx.agents`.
    let pure = CheckOptions::with_profile(CapProfile::PURE);
    for (field, snippet) in [
        ("cx.vc", "let _ = cx.vc.repo(\"r\").await?;"),
        ("cx.repo", "let _ = cx.repo.read_to_string(\"a\").await?;"),
        ("cx.work", "cx.work.write(\"a\", \"b\").await?;"),
        ("cx.agents", "let _ = cx.agents.spawn(Task::new(\"t\")).await?;"),
    ] {
        let src = format!(
            "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> {{\n    {snippet}\n    Ok(())\n}}\n"
        );
        assert_t0110_only(&src, pure, field, "");
    }

    // `NONE`: rejects `cx.clock` and `cx.rand` with `T0110`.
    let none = CheckOptions::with_profile(CapProfile::NONE);
    assert_t0110_only(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.clock.now().await?; Ok(()) }",
        none,
        "cx.clock",
        "clock",
    );
    assert_t0110_only(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.rand.u64().await?; Ok(()) }",
        none,
        "cx.rand",
        "rand",
    );

    // Verify profile threads through `lint_program_with_profile` on early parse errors
    // and through `resolve::load_and_resolve_with_profile` for `lib::*` modules.
    let parse_err_src = "fn broken( { let _ = std::fs::read_to_string(\"x\"); }";
    let parse_wot = check_source(parse_err_src, lib_opts());
    assert!(
        parse_wot
            .diagnostics
            .iter()
            .any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains("cx.vc"))
    );
    let parse_local = check_source(parse_err_src, local_lib_opts());
    assert!(
        parse_local
            .diagnostics
            .iter()
            .any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains("cx.repo"))
    );

    let provider = MemoryModuleProvider::new()
        .with_module("badfs", "pub fn r() { let _ = std::fs::read_to_string(\"x\"); }");
    let lib_wot = check_source_with_provider(
        "use lib::badfs::r; fn main_like() { r(); }",
        &provider,
        lib_opts(),
    );
    assert!(
        lib_wot
            .diagnostics
            .iter()
            .any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains("cx.vc"))
    );
    let lib_local = check_source_with_provider(
        "use lib::badfs::r; fn main_like() { r(); }",
        &provider,
        local_lib_opts(),
    );
    assert!(
        lib_local
            .diagnostics
            .iter()
            .any(|d| d.code == "T0005" && d.help.as_deref().unwrap_or("").contains("cx.repo"))
    );
}

#[test]
fn p15_reject_ref_keys_and_elements_in_maps_and_sets() {
    let expected = "references cannot be stored as map/set keys or elements in Tine; use owned String keys (.to_string())";

    for src in [
        "use tine_std::prelude::*; fn f() { let _m: HashMap<&str, i64> = HashMap::new(); }",
        "use tine_std::prelude::*; fn f() { let _m: BTreeMap<&str, i64> = BTreeMap::new(); }",
        "use tine_std::prelude::*; fn f() { let _s: HashSet<&str> = HashSet::new(); }",
        "use tine_std::prelude::*; fn f() { let _s: BTreeSet<&i32> = BTreeSet::new(); }",
        "use tine_std::prelude::*; fn f(_m: HashMap<&str, i64>) {}",
        "use tine_std::prelude::*; fn f() { let mut m = HashMap::new(); m.insert(\"a\", 1i64); let _ = m.get(\"a\"); }",
        "use tine_std::prelude::*; fn f() { let mut s = BTreeSet::new(); s.insert(\"a\"); let _ = s.contains(\"a\"); }",
    ] {
        let out = check_source(src, lib_opts());
        assert!(
            out.diagnostics.iter().any(|d| d.message.contains(expected)),
            "expected P15 error in:\n{src}\ngot:\n{}",
            out.render("p15.rs")
        );
        assert!(
            !out.diagnostics
                .iter()
                .any(|d| d.message.contains("expected `&str`, found `&str`")
                    || d.message.contains("expected &str, found &str")),
            "unexpected confusing self-contradictory lookup error in:\n{src}\ngot:\n{}",
            out.render("p15.rs")
        );
    }
}

#[test]
fn p16_reject_unresolved_type_vars_with_t0105_and_json_hint() {
    let vec_out = check_source("fn f() { let v = Vec::new(); }", lib_opts());
    assert!(
        vec_out
            .diagnostics
            .iter()
            .any(|d| d.code == "T0105" && d.message.contains("type annotations needed for `v`")),
        "expected T0105 for unresolved Vec::new, got:\n{}",
        vec_out.render("p16_vec.rs")
    );

    let json_src = r#"
use tine_std::prelude::*;
use tine_std::json::from_json_str;

fn parse_bad(s: &str) -> Result<()> {
    let data = from_json_str(s)?;
    let _ = data;
    Ok(())
}
"#;
    let json_out = check_source(json_src, lib_opts());
    assert!(
        json_out.diagnostics.iter().any(|d| {
            d.code == "T0105"
                && d.message.contains("type annotations needed for `data`")
                && d.help
                    .as_deref()
                    .unwrap_or("")
                    .contains("consider giving `data` the explicit type `JsonValue`")
        }),
        "expected T0105 with JsonValue hint, got:\n{}",
        json_out.render("p16_json.rs")
    );
}

#[test]
fn p18_f13_reject_ambiguous_into_and_narrowing_into() {
    assert_has_code(r#"fn f() { let _x = "a".into(); }"#, "T0105");
    assert_has_code(r#"fn f() { let _x: u32 = 1u64.into(); }"#, "T0105");
}

#[test]
fn set_algebra_dual_borrow_and_non_double_ended_rejections() {
    for set_ty in ["HashSet", "BTreeSet"] {
        for op in ["union", "intersection", "difference", "symmetric_difference"] {
            // Mutate `self` while holding set-algebra iterator
            let mutate_self = format!(
                r#"
use tine_std::prelude::*;
fn f() {{
    let mut a: {set_ty}<i32> = {set_ty}::new();
    let b: {set_ty}<i32> = {set_ty}::new();
    let it = a.{op}(&b);
    a.insert(9);
    let _ = it.count();
}}
"#
            );
            assert_has_code(&mutate_self, "T0202");

            // Mutate `other` while holding set-algebra iterator
            let mutate_other = format!(
                r#"
use tine_std::prelude::*;
fn f() {{
    let a: {set_ty}<i32> = {set_ty}::new();
    let mut b: {set_ty}<i32> = {set_ty}::new();
    let it = a.{op}(&b);
    b.insert(9);
    let _ = it.count();
}}
"#
            );
            assert_has_code(&mutate_other, "T0202");

            // Mutate `other` while holding chained `.copied()` iterator
            let mutate_after_copied = format!(
                r#"
use tine_std::prelude::*;
fn f() {{
    let a: {set_ty}<i32> = {set_ty}::new();
    let mut b: {set_ty}<i32> = {set_ty}::new();
    let it = a.{op}(&b).copied();
    b.insert(9);
    let _ = it.count();
}}
"#
            );
            assert_has_code(&mutate_after_copied, "T0202");

            // Mutate `other` inside a `for` loop over set-algebra iterator
            let mutate_in_for = format!(
                r#"
use tine_std::prelude::*;
fn f() {{
    let a: {set_ty}<i32> = {set_ty}::new();
    let mut b: {set_ty}<i32> = {set_ty}::new();
    for x in a.{op}(&b) {{
        let _ = x;
        b.insert(1);
    }}
}}
"#
            );
            assert_has_code(&mutate_in_for, "T0202");

            // Mutate `self` when borrowed through `&Set` ref binding
            let mutate_via_ref = format!(
                r#"
use tine_std::prelude::*;
fn f() {{
    let mut a: {set_ty}<i32> = {set_ty}::new();
    let b: {set_ty}<i32> = {set_ty}::new();
    let ra = &a;
    let it = ra.{op}(&b);
    a.insert(1);
    let _ = it.count();
}}
"#
            );
            assert_has_code(&mutate_via_ref, "T0202");

            // Negative `.rev()` test (`double_ended: false`)
            let rev_src = format!(
                r#"
use tine_std::prelude::*;
fn f() {{
    let a: {set_ty}<i32> = {set_ty}::new();
    let b: {set_ty}<i32> = {set_ty}::new();
    let _ = a.{op}(&b).rev().count();
}}
"#
            );
            assert_has_code(&rev_src, "T0105");
        }
    }

    // Borrow of inner-scoped `other` cannot outlive its block
    assert_has_code(
        r#"
use tine_std::prelude::*;
fn f() {
    let a: HashSet<i32> = HashSet::new();
    let it = {
        let b: HashSet<i32> = HashSet::new();
        a.union(&b)
    };
    let _ = it.count();
}
"#,
        "T0203",
    );
}

#[test]
fn p4_suppresses_follow_on_t0101_on_t0005_std_path() {
    let out = check_source(
        r#"fn f() { let _ = std::fs::read_to_string("a.txt"); }"#,
        lib_opts(),
    );
    assert!(
        out.diagnostics.iter().any(|d| d.code == "T0005"),
        "expected T0005, got:\n{}",
        out.render("p4.rs")
    );
    assert!(
        !out.diagnostics.iter().any(|d| d.code == "T0101"),
        "expected no follow-on T0101, got:\n{}",
        out.render("p4.rs")
    );
}

#[test]
fn p3_f7_dedup_repeated_t0110_with_profile_hints() {
    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _a = cx.repo.read_to_string("a.txt").await?;
    let _b = cx.repo.read_to_string("b.txt").await?;
    let _c = cx.repo.list("").await?;
    Ok(())
}
"#;
    let out = check_source(src, entry_opts());
    assert_eq!(
        out.diagnostics.len(),
        1,
        "expected deduplicated single T0110, got:\n{}",
        out.render("p3.rs")
    );
    let d = &out.diagnostics[0];
    assert_eq!(d.code, "T0110");
    let help = d.help.as_deref().unwrap_or("");
    assert!(
        help.contains("--profile local") && help.contains("--repo <dir>"),
        "expected actionable cx.repo hint, got: {help}"
    );
}

#[test]
fn p18_f12_dyn_fn_wrong_arg_sig_method_suggestions_and_p21_lifetimes() {
    // Bare unboxed dyn Fn / FnMut / FnOnce still rejected with T0109
    for tr in ["Fn(i32) -> i32", "FnMut(i32)", "FnOnce()"] {
        let src = format!("fn f(_g: dyn {tr}) {{}}");
        let out = check_source(&src, lib_opts());
        assert!(
            out.diagnostics.iter().any(|d| d.code == "T0109"),
            "expected T0109 for bare unboxed dyn {tr}, got:\n{}",
            out.render("dyn_fn.rs")
        );
    }

    // F12: wrong arg count includes full signature
    let arg_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.exec.run("echo").await?;
    Ok(())
}
"#;
    let arg_out = check_source(arg_src, CheckOptions::all());
    assert!(
        arg_out.diagnostics.iter().any(|d| {
            d.code == "T0105"
                && d.message
                    .contains("expected 2 arguments, found 1: cx.exec.run(command: &str, opts: Option<ExecOpts>) -> Result<ExecResult>")
        }),
        "expected full signature in wrong arg count error, got:\n{}",
        arg_out.render("arg_sig.rs")
    );

    // F12: no method named X lists available methods sorted closest-first
    let meth_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx.rand.next_u64().await?;
    Ok(())
}
"#;
    let meth_out = check_source(meth_src, CheckOptions::all());
    assert!(
        meth_out.diagnostics.iter().any(|d| {
            d.code == "T0101"
                && d.message.contains("no method named `next_u64`")
                && d.help.as_deref() == Some("available methods: u64, range, shuffle")
        }),
        "expected Levenshtein-sorted available methods on cx.rand, got:\n{}",
        meth_out.render("method_suggest.rs")
    );

    // P21: single apostrophe in T0002 lifetime lint
    let lt_out = check_source(
        "fn f<'a>(_x: &'a str) {}\nconst S: &'static str = \"x\";\n",
        lib_opts(),
    );
    assert!(
        lt_out
            .diagnostics
            .iter()
            .any(|d| d.code == "T0002" && d.message.contains("'a") && !d.message.contains("''a")),
        "expected single-apostrophe 'a in T0002, got:\n{}",
        lt_out.render("lt.rs")
    );
    assert!(
        lt_out.diagnostics.iter().any(|d| {
            d.code == "T0002" && d.message.contains("'static") && !d.message.contains("''static")
        }),
        "expected single-apostrophe 'static in T0002, got:\n{}",
        lt_out.render("lt.rs")
    );
}

#[test]
fn phase2b_box_dyn_fn_rejections() {
    // 1. Implicit `'static` bound on Box<dyn Fn*>: reject capturing local &T / &mut T / non-move borrows
    assert_has_code(
        r#"
        fn f() {
            let x = 10i64;
            let r = &x;
            let _: Box<dyn Fn() -> i64> = Box::new(move || *r);
        }
        "#,
        "T0202",
    );
    assert_has_code(
        r#"
        fn f() {
            let mut x = 10i64;
            let r = &mut x;
            let _: Box<dyn FnMut()> = Box::new(move || { *r += 1; });
        }
        "#,
        "T0202",
    );
    assert_has_code(
        r#"
        fn f() {
            let s = String::from("hi");
            let _: Box<dyn Fn() -> usize> = Box::new(|| s.len());
        }
        "#,
        "T0202",
    );
    assert_has_code(
        r#"
        fn bad_param(s: &str) -> Box<dyn Fn() -> usize> {
            Box::new(move || s.len())
        }
        "#,
        "T0202",
    );

    // 2. Capturing closures (with or without `move`) cannot unify with fn(...) -> ... (FnPtr)
    assert_has_code(
        r#"
        fn f() {
            let k = 1i64;
            let _: fn(i64) -> i64 = |x| x + k;
        }
        "#,
        "T0105",
    );
    assert_has_code(
        r#"
        fn f() {
            let k = 1i64;
            let _: fn(i64) -> i64 = move |x| x + k;
        }
        "#,
        "T0105",
    );

    // 3. Box<dyn FnMut> requires `mut` binding and forbids overlapping calls like `f(f(1))`
    assert_has_error(
        r#"
        fn f() {
            let mut acc = 0i64;
            let fm: Box<dyn FnMut(i64) -> i64> = Box::new(move |d| { acc += d; acc });
            let _ = fm(1);
        }
        "#,
    );
    assert_has_code(
        r#"
        fn f() {
            let mut acc = 0i64;
            let mut fm: Box<dyn FnMut(i64) -> i64> = Box::new(move |d| { acc += d; acc });
            let _ = fm(fm(1));
        }
        "#,
        "T0202",
    );

    // 4. Box<dyn FnOnce> single-call move check and rejection behind `&`, indexing, or `(*f)()`
    assert_has_code(
        r#"
        fn f() {
            let s = String::from("a");
            let fo: Box<dyn FnOnce() -> usize> = Box::new(move || s.len());
            let _ = fo();
            let _ = fo();
        }
        "#,
        "T0201",
    );
    assert_has_code(
        r#"
        fn bad(fo: &Box<dyn FnOnce() -> i64>) -> i64 {
            fo()
        }
        "#,
        "T0201",
    );
    assert_has_code(
        r#"
        fn bad_index() -> i64 {
            let v: Vec<Box<dyn FnOnce() -> i64>> = vec![Box::new(|| 1)];
            v[0]()
        }
        "#,
        "T0201",
    );
    assert_has_error(
        r#"
        fn bad_deref() -> i64 {
            let fo: Box<dyn FnOnce() -> i64> = Box::new(|| 1);
            (*fo)()
        }
        "#,
    );

    // 5. Incompatible Fn* kinds and downcasting rejections
    assert_has_code(
        r#"
        fn f() {
            let mut n = 0i64;
            let _: Box<dyn Fn() -> i64> = Box::new(move || { n += 1; n });
        }
        "#,
        "T0105",
    );
    assert_has_code(
        r#"
        fn f() {
            let s = String::from("x");
            let _: Box<dyn Fn() -> String> = Box::new(move || s);
        }
        "#,
        "T0105",
    );
    assert_has_code(
        r#"
        fn down_once(f: Box<dyn FnOnce() -> i64>) -> Box<dyn Fn() -> i64> {
            f
        }
        "#,
        "T0105",
    );
    assert_has_code(
        r#"
        fn down_mut(f: Box<dyn FnMut() -> i64>) -> Box<dyn Fn() -> i64> {
            f
        }
        "#,
        "T0105",
    );

    // 6. Bare unboxed `dyn Fn*` (value by-value or inside non-pointer wrapper) rejected with T0109
    assert_has_code(
        "fn bare(f: dyn Fn(i64) -> i64) -> i64 { let _ = f; 0 }\n",
        "T0109",
    );
    assert_has_code(
        "fn wrapped() { let _: Box<Option<dyn Fn()>> = Box::new(None); }\n",
        "T0109",
    );
}

#[test]
fn actionable_lint_help_for_forbidden_crates_fs_and_collections() {
    let cases = [
        (
            "use serde::Deserialize;",
            "T0010",
            "tine_std::json::{to_json, from_json",
        ),
        (
            "fn f() { let _ = serde_json::json!({}); }",
            "T0008",
            "tine_std::json::{to_json, from_json",
        ),
        (
            "fn f() { let _ = anyhow::anyhow!(\"oops\"); }",
            "T0008",
            "tine_std::Result<T>",
        ),
        (
            "#[derive(Serialize, Deserialize)] struct Item { x: i64 }",
            "T0009",
            "tine_std::json::{to_json, from_json",
        ),
        (
            "#[derive(Debug)] struct Item { #[serde(default)] x: i64 }",
            "T0009",
            "tine_std::json::{to_json, from_json",
        ),
        (
            "use anyhow::Result; fn f() -> Result<()> { Ok(()) }",
            "T0010",
            "tine_std::Result<T>",
        ),
        (
            "fn f() -> anyhow::Result<i64> { Ok(1) }",
            "T0010",
            "tine_std::Result<T>",
        ),
        (
            "use thiserror::Error;",
            "T0010",
            "tine_std::Result<T>",
        ),
        (
            "#[derive(Debug, Error)] enum MyErr { Bad }",
            "T0009",
            "tine_std::Result<T>",
        ),
        (
            "#[derive(Debug)] enum MyErr { #[error(\"bad\")] Bad }",
            "T0009",
            "tine_std::Result<T>",
        ),
        (
            "use std::collections::*;",
            "T0005",
            "use tine_std::prelude::*;",
        ),
        (
            "use std::collections::HashSet;",
            "T0005",
            "tine_std::collections::HashSet",
        ),
    ];

    for (src, code, needle) in cases {
        let out = check_source(src, lib_opts());
        assert!(
            out.diagnostics
                .iter()
                .any(|d| d.code == code && d.help.as_deref().unwrap_or("").contains(needle)),
            "expected {code} help containing `{needle}` for `{src}`, got:\n{}",
            out.render("actionable.rs")
        );
    }
}

#[test]
fn b1_to_b12_rejections() {
    // B1: private visibility across sibling modules (fn, struct, enum, type alias, trait, const, inherent method)
    assert_has_code(
        "mod a { fn secret() {} }\nfn f() { a::secret(); }",
        "T0104",
    );
    assert_has_code(
        "mod a { struct Priv { x: i32 } }\nfn f() { let _ = a::Priv { x: 1 }; }",
        "T0104",
    );
    assert_has_code(
        "mod a { enum PrivE { A } }\nfn f() { let _ = a::PrivE::A; }",
        "T0104",
    );
    assert_has_code(
        "mod a { type PrivT = i32; }\nfn f(_x: a::PrivT) {}",
        "T0104",
    );
    assert_has_code(
        "mod a { trait PrivTr { fn m(&self); } }\nfn f<T: a::PrivTr>(_x: T) {}",
        "T0104",
    );
    assert_has_code(
        "mod a { const SECRET: i32 = 1; }\nfn f() -> i32 { a::SECRET }",
        "T0104",
    );
    assert_has_code(
        "mod a { pub struct S; impl S { fn priv_m(&self) {} } }\nfn f(s: a::S) { s.priv_m(); }",
        "T0104",
    );
    assert_has_code(
        "mod a { use super::b::PrivUse; }\nmod b { pub struct PrivUse; }\nfn f(_x: a::PrivUse) {}",
        "T0104",
    );
    assert_has_code(
        "mod a { fn priv_only() {} }\nmod b { use super::a::priv_only; }",
        "T0104",
    );

    // B2: FnOnce called twice, FnMut on immutable binding, Box<dyn Fn()> rejecting FnOnce, closure ref outlive
    assert_has_code(
        "fn f() { let s = String::from(\"x\"); let c = || drop(s); c(); c(); }",
        "T0201",
    );
    assert_has_code(
        "fn f() { let mut n = 0i32; let c = || { n += 1; }; c(); }",
        "T0204",
    );
    assert_has_code(
        "fn f() { let s = String::from(\"x\"); let _b: Box<dyn Fn()> = Box::new(|| drop(s)); }",
        "T0105",
    );
    assert_has_code(
        "fn takes_fn<F: Fn()>(f: F) { f(); }\nfn main() { let s = String::from(\"x\"); takes_fn(|| drop(s)); }",
        "T0105",
    );
    assert_has_code(
        "fn f() { let _b: Box<dyn Fn(i32) -> i32> = Box::new(|s: String| s); }",
        "T0105",
    );
    assert_has_code(
        "fn f() { let _c = |x: i32| &x; }",
        "T0203",
    );

    // B3: MaybeInit read / immutable reassign, PartialMoved union, Assign uninit base / index, Rc/RefCell/Cell ref escape
    assert_has_code(
        "fn f(c: bool) -> i32 { let x: i32; if c { x = 1; } x }",
        "T0201",
    );
    assert_has_code(
        "fn f(c: bool) { let x: i32; if c { x = 1; } x = 2; }",
        "T0204",
    );
    assert_has_code(
        "struct P { a: String, b: String }\nfn f(c: bool, p: P) { if c { drop(p.a); } else { drop(p.b); } let _ = p.b; }",
        "T0201",
    );
    assert_has_code(
        "struct S { x: i32 }\nfn f() { let mut s: S; s.x = 1; }",
        "T0201",
    );
    assert_has_code(
        "fn f() { let mut v: Vec<i32>; v[0] = 1; }",
        "T0201",
    );
    assert_has_code(
        "fn f() { let mut v = vec![1, 2]; let i: usize; v[i] = 3; }",
        "T0201",
    );
    assert_has_code(
        "use std::rc::Rc;\nfn f() -> Rc<&i32> { let x = 1i32; Rc::new(&x) }",
        "T0203",
    );
    assert_has_code(
        "use std::cell::RefCell;\nfn f() -> RefCell<&i32> { let x = 1i32; RefCell::new(&x) }",
        "T0203",
    );
    assert_has_code(
        "use std::cell::Cell;\nfn f() -> Cell<&i32> { let x = 1i32; Cell::new(&x) }",
        "T0203",
    );

    // B4: conflicting two-phase mut arg, conflicting closure args, container escaping ref
    assert_has_code(
        "fn f() { let mut v = vec![1i32]; v.push({ v.push(2); 3 }); }",
        "T0202",
    );
    assert_has_code(
        "fn pair<A: FnMut(), B: FnMut()>(mut a: A, mut b: B) { a(); b(); }\nfn f() { let mut v = vec![1]; pair(|| v.push(2), || v.push(3)); }",
        "T0202",
    );
    assert_has_code(
        "fn f() -> usize { let mut v = Vec::new(); { let s = String::from(\"x\"); v.push(&s); } v.len() }",
        "T0203",
    );
    assert_has_code(
        "fn f() -> usize { let mut x = 1i32; let mut v = Vec::new(); v.push(&x); x = 2; v.len() }",
        "T0202",
    );

    // B5: uncalled generic function still caught for exhaustiveness despite preceding concrete struct
    assert_has_code(
        "struct Conc { a: i32 }\nenum GE<T> { A(T), B }\nfn uncalled<T>(e: GE<T>) { match e { GE::A(_) => {} } }",
        "T0120",
    );

    // B6: asymmetric `!` and non-`()` loop tails
    assert_has_code("fn f() { let _x: ! = 42; }", "T0105");
    assert_has_code("fn f() -> ! { 42 }", "T0105");
    assert_has_code("fn f() -> ! {}", "T0105");
    assert_has_code("fn f() -> ! { return; }", "T0105");
    assert_has_code("fn f() { loop { 42 } }", "T0105");
    assert_has_code("fn f(c: bool) { while c { 42 } }", "T0105");
    assert_has_code("fn f(o: Option<i32>) { while let Some(_) = o { 42 } }", "T0105");
    assert_has_code("fn f() { for _x in [1, 2] { 42 } }", "T0105");

    // B7: TineJson &T / HashMap non-String key, HashMap/HashSet not Ord/Hash, &T not Default/FromStr/Iterator, String::from(&String), Vec<NonInto> -> Value
    assert_has_code(
        "use tine_std::json::to_json;\nfn f() { let x = 1i32; let _ = to_json(&(&x)); }",
        "T0105",
    );
    assert_has_code(
        "use tine_std::prelude::*;\nuse tine_std::json::to_json;\nfn f() { let mut m: HashMap<i64, String> = HashMap::new(); m.insert(1, String::from(\"a\")); let _ = to_json(&m); }",
        "T0105",
    );
    assert_has_code(
        "use tine_std::prelude::*;\nfn req_ord<T: Ord>(_x: T) {}\nfn f() { let m: HashMap<String, i32> = HashMap::new(); req_ord(m); }",
        "T0105",
    );
    assert_has_code(
        "use tine_std::prelude::*;\nfn req_hash<T: Hash>(_x: T) {}\nfn f() { let s: HashSet<i32> = HashSet::new(); req_hash(s); }",
        "T0105",
    );
    assert_has_code(
        "fn req_def<T: Default>(_x: T) {}\nfn f() { let x = 1i32; req_def(&x); }",
        "T0105",
    );
    assert_has_code(
        "fn req_iter<I: Iterator>(_it: I) {}\nfn f() { let it = 0..3i32; req_iter(&it); }",
        "T0105",
    );
    assert_has_code(
        "fn f(s: String) -> String { String::from(&s) }",
        "T0105",
    );
    assert_has_code(
        "use tine_std::json::Value;\nstruct NoJson;\nfn f() { let _: Value = vec![NoJson].into(); }",
        "T0105",
    );

    // B9: wrong generic type-arg arity on CapMethod
    assert_has_code(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.work.read_to_string::<i32>(\"a\").await?; Ok(()) }",
        "T0105",
    );

    // B10: slice refutability & array pattern length mismatch & partial CapStruct match
    assert_has_code(
        "fn f(s: &[i32]) { let [a, b] = s; let _ = a + b; }",
        "T0121",
    );
    assert_has_code(
        "fn f(a: [i32; 3]) { let [x, y] = a; let _ = x + y; }",
        "T0105",
    );
    assert_has_code(
        "use tine_std::prelude::*;\nfn f(m: Metadata) -> i32 { match m { Metadata { is_file: true, .. } => 1 } }",
        "T0120",
    );
    assert_has_code(
        "fn f(a: [bool; 2]) -> i32 { match a { [true, _] => 1 } }",
        "T0120",
    );

    // B11: NamedStruct value ctor, <T as Tr>::Assoc, TypeAlias arity, unknown trait bound, duplicate inherent method, lib::* inherent impl
    assert_has_code(
        "mod m { pub struct Named { pub x: i32 } }\nuse m::Named;\nfn f() { let _ = Named; }",
        "T0101",
    );
    assert_has_code(
        "trait Tr { type Assoc; }\nfn f<T: Tr>(_x: <T as Tr>::Assoc) {}",
        "T0014",
    );
    assert_has_code(
        "type Pair<A, B> = (A, B);\nfn f(_x: Pair<i32>) {}",
        "T0101",
    );
    assert_has_code(
        "fn f<T: MissingTrait>(_x: T) {}",
        "T0101",
    );
    assert_has_code(
        "struct Dup;\nimpl Dup { fn a(&self) {} fn a(&self) {} }",
        "T0100",
    );

    let mut prov = tine_check::MemoryModuleProvider::new();
    prov.insert("ext", "pub struct Ext { pub v: i32 }");
    let lib_imp_out = tine_check::check_source_with_provider(
        "use lib::ext::Ext;\nimpl Ext { fn bad(&self) -> i32 { self.v } }",
        &prov,
        lib_opts(),
    );
    assert!(
        lib_imp_out.diagnostics.iter().any(|d| d.code == "T0101"),
        "expected T0101 for inherent impl on lib::* struct, got:\n{}",
        lib_imp_out.render("lib_impl.rs")
    );

    // B12: disallowed macros, closure return ref, aliased mem::forget, invalid format specs, float overflow
    assert_has_code("fn f() { dbg!(1); }", "T0008");
    assert_has_code("fn f() { eprint!(\"x\"); }", "T0008");
    assert_has_code("fn f() { unimplemented!(); }", "T0008");
    assert_has_code("fn f() { let _ = |x: i32| -> &i32 { &x }; }", "T0013");
    assert_has_code("use std::mem;\nfn f() { let s = String::from(\"x\"); mem::forget(s); }", "T0005");
    assert_has_code("fn f() { let _ = format!(\"{:q}\", 1); }", "T0110");
    assert_has_code("fn f() { let _ = format!(\"{:foo?}\", 1); }", "T0110");
    assert_has_code("fn f() { let _x = 1e400; }", "T0105");
    assert_has_code("fn f() { let _y = 1e50f32; }", "T0105");
}


