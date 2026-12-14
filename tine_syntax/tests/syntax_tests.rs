use tine_syntax::{
    SourceMap, Span,
    ast::{
        BinOp, ExternDef, FnParam, GenericArg, GenericParam, Item, MacroArgs, MacroDelimiter, Pat,
        PathArgs, Stmt, StructKind, Ty, UseTreeKind, Visibility, WherePredKind,
    },
    parse, parse_expr, parse_expr_list, parse_pat, parse_ty,
};

#[test]
fn parses_sql_audit_program_from_spec() {
    let src = r#"use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let modules: Vec<String> = cx.repo.glob("src/**/*.rs").await?;
    let mut handles = Vec::new();
    for m in &modules {
        let grant = cx.repo.file(m).await?.read_only();
        let task = Task::new(format!("Audit {m} for unsafe SQL"))
            .budget_microusd(500_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);   // owned AgentHandle; the child starts now
    }
    let reports = join_all(handles).await;            // Vec<Result<Report>>
    let flagged = reports.iter().filter(|r| matches!(r, Ok(rep) if rep.found())).count();
    println!("{flagged} of {} modules flagged", modules.len());
    Ok(())
}
"#;

    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    assert_eq!(out.program.items.len(), 2);

    // 1. `use tine_std::prelude::*;`
    let Item::Use(u) = &out.program.items[0] else {
        panic!("expected Use item");
    };
    assert!(!u.is_pub);
    assert_eq!(u.visibility, Visibility::Private);
    assert!(matches!(u.tree.kind, UseTreeKind::Glob));
    let flat = u.tree.flatten();
    assert_eq!(flat.len(), 1);
    assert_eq!(flat[0].segments, vec!["tine_std", "prelude"]);
    assert!(flat[0].is_glob);
    assert_eq!(out.source_map.snippet(u.span), "use tine_std::prelude::*;");

    // 2. `pub async fn run(cx: Cx) -> Result<()>`
    let Item::Fn(f) = &out.program.items[1] else {
        panic!("expected Fn item");
    };
    assert!(f.is_pub);
    assert_eq!(f.visibility, Visibility::Public);
    assert!(f.is_async);
    assert!(!f.is_unsafe);
    assert!(f.abi.is_none());
    assert_eq!(f.name, "run");
    assert_eq!(f.params.len(), 1);
    match &f.params[0] {
        FnParam::Typed(tp) => {
            assert!(matches!(&tp.pat, Pat::Ident { name, is_mut: false, .. } if name == "cx"));
            assert!(matches!(&tp.ty, Ty::Path(p) if p.as_ident() == Some("Cx")));
        }
        _ => panic!("expected typed param"),
    }
    let Some(Ty::Path(ret_p)) = &f.ret_ty else {
        panic!("expected Result<()> return type");
    };
    assert_eq!(ret_p.segments[0].ident, "Result");
    match &ret_p.segments[0].args {
        Some(PathArgs::AngleBracketed { args, .. }) => {
            assert_eq!(args.len(), 1);
            assert!(matches!(args[0], GenericArg::Type(Ty::Unit(_))));
        }
        other => panic!("unexpected ret generic args: {other:?}"),
    }

    let body = f.body.as_ref().expect("fn body");
    assert_eq!(body.stmts.len(), 6);
    assert!(body.tail_expr.is_some());

    // Check `for m in &modules` -> `format!("Audit {m} for unsafe SQL")`
    let Stmt::Expr(for_expr, false) = &body.stmts[2] else {
        panic!("expected for loop stmt, got {:?}", body.stmts[2]);
    };
    let tine_syntax::ast::Expr::For { body: for_body, .. } = for_expr else {
        panic!("expected Expr::For");
    };
    let Stmt::Let(task_let) = &for_body.stmts[1] else {
        panic!("expected task let");
    };
    // Verify `format!` inside `Task::new(...)`
    let Some(tine_syntax::ast::Expr::MethodCall { receiver, .. }) = &task_let.init else {
        panic!("expected method call chain");
    };
    let tine_syntax::ast::Expr::MethodCall { receiver, .. } = receiver.as_ref() else {
        panic!("expected budget_microusd method call");
    };
    let tine_syntax::ast::Expr::Call { args, .. } = receiver.as_ref() else {
        panic!("expected Task::new call");
    };
    let tine_syntax::ast::Expr::MacroCall(fmt_mc) = &args[0] else {
        panic!("expected format! macro call");
    };
    assert_eq!(fmt_mc.macro_name(), Some("format"));
    match &fmt_mc.args {
        MacroArgs::Format {
            writer: None,
            template: Some(tpl),
            args,
            ..
        } => {
            assert_eq!(tpl, "Audit {m} for unsafe SQL");
            assert!(args.is_empty());
        }
        other => panic!("unexpected format args: {other:?}"),
    }

    // Check `let flagged = reports.iter().filter(|r| matches!(r, Ok(rep) if rep.found())).count();`
    let Stmt::Let(flagged_let) = &body.stmts[4] else {
        panic!("expected flagged let");
    };
    let Some(tine_syntax::ast::Expr::MethodCall {
        method: count_m,
        receiver: filter_call,
        ..
    }) = &flagged_let.init
    else {
        panic!("expected .count()");
    };
    assert_eq!(count_m, "count");
    let tine_syntax::ast::Expr::MethodCall {
        method: filter_m,
        args: filter_args,
        ..
    } = filter_call.as_ref()
    else {
        panic!("expected .filter(...)");
    };
    assert_eq!(filter_m, "filter");
    let tine_syntax::ast::Expr::Closure { body: clos_body, .. } = &filter_args[0] else {
        panic!("expected closure");
    };
    let tine_syntax::ast::Expr::MacroCall(matches_mc) = clos_body.as_ref() else {
        panic!("expected matches! macro");
    };
    assert_eq!(matches_mc.macro_name(), Some("matches"));
    match &matches_mc.args {
        MacroArgs::Matches { expr, pat, guard } => {
            assert!(matches!(expr.as_ref(), tine_syntax::ast::Expr::Path(p) if p.as_ident() == Some("r")));
            assert!(matches!(
                pat.as_ref(),
                Pat::TupleStruct { path, elems, .. }
                if path.as_ident() == Some("Ok") && elems.len() == 1
            ));
            let g = guard.as_ref().expect("expected if guard");
            assert!(matches!(
                g.as_ref(),
                tine_syntax::ast::Expr::MethodCall { method, .. } if method == "found"
            ));
        }
        other => panic!("unexpected matches args: {other:?}"),
    }

    // Check `println!("{flagged} of {} modules flagged", modules.len());`
    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(println_mc), true) = &body.stmts[5] else {
        panic!("expected println! expr stmt, got {:?}", body.stmts[5]);
    };
    assert_eq!(println_mc.macro_name(), Some("println"));
    match &println_mc.args {
        MacroArgs::Format {
            writer: None,
            template: Some(tpl),
            args,
            ..
        } => {
            assert_eq!(tpl, "{flagged} of {} modules flagged");
            assert_eq!(args.len(), 1);
            assert!(args[0].name.is_none());
            assert!(matches!(
                &args[0].value,
                tine_syntax::ast::Expr::MethodCall { method, .. } if method == "len"
            ));
        }
        other => panic!("unexpected println args: {other:?}"),
    }
}

#[test]
fn parses_all_subset_constructs_from_2_2() {
    let src = r#"
#![allow(unused)]

use std::collections::{BTreeMap, BTreeSet as Set};
use tine_std::prelude::{*, self};

#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    pub x: i64,
    y: i64,
}

pub enum Msg {
    Empty,
    Pair(i32, String),
    Named { id: u64, data: Vec<u8> },
}

pub trait Summarizable {
    fn summary(&self) -> &str;
    fn tag(&self) -> String {
        format!("[{}]", self.summary())
    }
}

impl Point {
    pub fn new(x: i64, y: i64) -> Self {
        Self { x, y }
    }
}

pub mod helpers {
    fn lines_of(s: &str) -> impl Iterator<Item = &str> {
        s.lines()
    }
}

#[allow(dead_code, clippy::needless_return)]
fn exercises<T: Ord + Clone>(items: Vec<T>, flag: bool, cb: impl Fn(&T) -> bool) -> Result<i32, String>
where
    T: core::fmt::Debug,
{
    let pair: (i32, f64) = (10, 2.5);
    let idx_val = pair.0 as i64;
    let mut arr = [1, 2, 3];
    let rep = [0u8; 4];
    let slice: &[i32] = &arr[0..=1];
    let full = &arr[..];
    let open_end = &arr[1..];
    let open_start = &arr[..2];
    let open_incl = &arr[..=2];
    let _ = (idx_val, rep, slice, full, open_end, open_start, open_incl);

    let p = Point { x: 1, ..Point::new(2, 3) };
    let Point { x, y: py } = p;
    let sum = x + py;

    let Ok(parsed) = "42".parse::<i32>() else {
        return Err("bad int".to_owned());
    };

    let labeled = 'blk: {
        if let Some(first) = items.first() && cb(first) {
            break 'blk 100;
        }
        let mut i = 0;
        'outer: loop {
            while let Some(_) = items.get(i) {
                i += 1;
                if i > 2 {
                    break 'outer;
                } else {
                    continue 'outer;
                }
            }
            break;
        }
        0
    };

    let matched = match (parsed, flag) {
        (n @ 1..=50, true) | (n @ 51..=100, false) if n % 2 == 0 => n,
        (-1, _) => 0,
        _ => -1,
    };

    let clos = move |a: i32, b| -> i32 {
        let mut r = a;
        r += b;
        r -= 1;
        r *= 2;
        r /= 2;
        r %= 10;
        r &= 7;
        r |= 1;
        r ^= 2;
        r <<= 1;
        r >>= 1;
        !r + (-r)
    };

    let boxed: Box<dyn Summarizable>;
    let _ = (sum, labeled, matched, clos(1, 2), &mut arr);
    let _ = items.iter().cloned().collect::<Vec<T>>();
    Ok(parsed)
}
"#;

    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    assert_eq!(out.program.attrs.len(), 1);
    assert!(out.program.attrs[0].is_inner);
    assert_eq!(out.program.attrs[0].name, "allow");
    assert_eq!(
        out.program.attrs[0].meta_list_items(),
        Some(vec!["unused".to_owned()])
    );

    // Check `#[derive(Debug, Clone, PartialEq)]` on Point
    let Item::Struct(point) = &out.program.items[2] else {
        panic!("expected Struct Point");
    };
    assert_eq!(point.attrs[0].name, "derive");
    assert_eq!(
        point.attrs[0].meta_list_items(),
        Some(vec![
            "Debug".to_owned(),
            "Clone".to_owned(),
            "PartialEq".to_owned()
        ])
    );
    match &point.kind {
        StructKind::Named(fields) => {
            assert_eq!(fields.len(), 2);
            assert!(fields[0].is_pub);
            assert!(!fields[1].is_pub);
        }
        _ => panic!("expected named struct"),
    }

    // Check `use` trees
    let Item::Use(u1) = &out.program.items[0] else {
        panic!("expected Use");
    };
    let flat1 = u1.tree.flatten();
    assert_eq!(flat1.len(), 2);
    assert_eq!(flat1[0].segments, vec!["std", "collections", "BTreeMap"]);
    assert_eq!(flat1[0].alias, None);
    assert_eq!(flat1[1].segments, vec!["std", "collections", "BTreeSet"]);
    assert_eq!(flat1[1].alias.as_deref(), Some("Set"));

    let Item::Use(u2) = &out.program.items[1] else {
        panic!("expected Use");
    };
    let flat2 = u2.tree.flatten();
    assert_eq!(flat2.len(), 2);
    assert_eq!(flat2[0].segments, vec!["tine_std", "prelude"]);
    assert!(flat2[0].is_glob);
    assert_eq!(flat2[1].segments, vec!["tine_std", "prelude"]);
    assert!(!flat2[1].is_glob);

    // Check Trait & default method
    let Item::Trait(tr) = &out.program.items[4] else {
        panic!("expected Trait");
    };
    assert_eq!(tr.items.len(), 2);
    let Item::Fn(m0) = &tr.items[0] else {
        panic!("expected fn in trait");
    };
    assert!(m0.body.is_none());
    assert!(matches!(m0.receiver(), Some(r) if r.is_ref && !r.is_mut));
    let Item::Fn(m1) = &tr.items[1] else {
        panic!("expected default fn in trait");
    };
    assert!(m1.body.is_some());

    // Check Mod and `impl Iterator<Item = &str>`
    let Item::Mod(m) = &out.program.items[6] else {
        panic!("expected Mod");
    };
    let mod_items = m.items.as_ref().expect("inline mod");
    let Item::Fn(lines_of) = &mod_items[0] else {
        panic!("expected fn lines_of");
    };
    assert!(!lines_of.is_pub);
    assert!(matches!(
        &lines_of.ret_ty,
        Some(Ty::ImplTrait { bounds, .. }) if bounds.len() == 1
    ));

    // Check `exercises` generic params, where clause, turbofish, and let-else
    let Item::Fn(ex) = &out.program.items[7] else {
        panic!("expected fn exercises");
    };
    assert_eq!(ex.attrs[0].name, "allow");
    assert_eq!(
        ex.attrs[0].meta_list_items(),
        Some(vec![
            "dead_code".to_owned(),
            "clippy::needless_return".to_owned()
        ])
    );
    assert_eq!(ex.generic_params.len(), 1);
    assert!(matches!(&ex.generic_params[0], GenericParam::Type(tp) if tp.name == "T" && tp.bounds.len() == 2));
    assert_eq!(ex.where_clause.len(), 1);
    assert!(matches!(&ex.where_clause[0].kind, WherePredKind::Type { bounds, .. } if bounds.len() == 1));
}

#[test]
fn preserves_all_forbidden_constructs_with_exact_spans() {
    let src = r#"
#[unsafe(no_mangle)]
pub unsafe extern "C" fn dangerous<'a, const N: usize>(p: *const u8, s: &'a str) -> &'a str {
    let r = &raw const *p;
    unsafe {
        let _ = r;
    }
    s
}

struct BadRef<'a> {
    inner: &'a i32,
    raw: *mut f64,
}

static mut COUNTER: i32 = 0;

extern "C" {
    fn c_func(x: i32, ...);
}

extern crate alloc;

macro_rules! my_mac {
    ($x:expr) => { $x };
}

union MyUnion {
    a: i32,
    b: f32,
}

type FnSig = unsafe extern "C" fn(*const u8) -> !;
"#;

    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);

    // 1. `pub unsafe extern "C" fn dangerous<'a, const N: usize>`
    let Item::Fn(f) = &out.program.items[0] else {
        panic!("expected Fn");
    };
    assert_eq!(f.attrs[0].name, "unsafe");
    assert_eq!(f.attrs[0].tokens_text, "(no_mangle)");
    assert!(f.is_pub);
    assert!(f.is_unsafe);
    assert_eq!(f.abi.as_deref(), Some("C"));
    assert_eq!(f.generic_params.len(), 2);
    match &f.generic_params[0] {
        GenericParam::Lifetime(lp) => {
            assert_eq!(lp.name, "'a");
            assert_eq!(out.source_map.snippet(lp.span), "'a");
        }
        other => panic!("expected Lifetime param, got {other:?}"),
    }
    match &f.generic_params[1] {
        GenericParam::Const(cp) => {
            assert_eq!(cp.name, "N");
            assert_eq!(out.source_map.snippet(cp.span), "const N: usize");
        }
        other => panic!("expected Const param, got {other:?}"),
    }
    match &f.params[0] {
        FnParam::Typed(tp) => {
            assert!(matches!(tp.ty, Ty::RawPtr { is_mut: false, .. }));
            assert_eq!(out.source_map.snippet(tp.ty.span()), "*const u8");
        }
        _ => panic!("expected raw ptr param"),
    }
    match &f.params[1] {
        FnParam::Typed(tp) => {
            assert!(matches!(
                &tp.ty,
                Ty::Ref {
                    is_mut: false,
                    lifetime: Some(lt),
                    ..
                } if lt == "'a"
            ));
        }
        _ => panic!("expected lifetime ref param"),
    }

    let body = f.body.as_ref().unwrap();
    let Stmt::Let(let_raw) = &body.stmts[0] else {
        panic!("expected let r");
    };
    assert!(matches!(
        let_raw.init,
        Some(tine_syntax::ast::Expr::RawRef { is_mut: false, .. })
    ));
    let Stmt::Expr(tine_syntax::ast::Expr::Block(unsafe_blk), false) = &body.stmts[1] else {
        panic!("expected unsafe block");
    };
    assert!(unsafe_blk.is_unsafe);
    assert!(out.source_map.snippet(unsafe_blk.span).starts_with("unsafe {"));

    // 2. `struct BadRef<'a>` with `&'a i32` and `*mut f64`
    let Item::Struct(bad_ref) = &out.program.items[1] else {
        panic!("expected Struct BadRef");
    };
    assert!(matches!(&bad_ref.generic_params[0], GenericParam::Lifetime(lp) if lp.name == "'a"));
    if let StructKind::Named(fields) = &bad_ref.kind {
        assert!(matches!(&fields[0].ty, Ty::Ref { lifetime: Some(lt), .. } if lt == "'a"));
        assert!(matches!(&fields[1].ty, Ty::RawPtr { is_mut: true, .. }));
    } else {
        panic!("expected named fields");
    }

    // 3. `static mut COUNTER: i32 = 0;`
    let Item::Static(st) = &out.program.items[2] else {
        panic!("expected Static");
    };
    assert!(st.is_mut);
    assert_eq!(st.name, "COUNTER");
    assert_eq!(
        out.source_map.snippet(st.span),
        "static mut COUNTER: i32 = 0;"
    );

    // 4. `extern "C" { ... }`
    let Item::Extern(ExternDef::Block { abi, items, span, .. }) = &out.program.items[3] else {
        panic!("expected Extern::Block");
    };
    assert_eq!(abi.as_deref(), Some("C"));
    assert_eq!(items.len(), 1);
    assert!(out.source_map.snippet(*span).starts_with("extern \"C\""));

    // 5. `extern crate alloc;`
    let Item::Extern(ExternDef::Crate { name, .. }) = &out.program.items[4] else {
        panic!("expected Extern::Crate");
    };
    assert_eq!(name, "alloc");

    // 6. `macro_rules! my_mac`
    let Item::MacroRules(mr) = &out.program.items[5] else {
        panic!("expected MacroRules");
    };
    assert_eq!(mr.name, "my_mac");
    assert!(!mr.is_macro_2);
    assert_eq!(out.source_map.snippet(mr.name_span), "my_mac");

    // 7. `union MyUnion`
    let Item::Union(u) = &out.program.items[6] else {
        panic!("expected Union");
    };
    assert_eq!(u.name, "MyUnion");

    // 8. `type FnSig = unsafe extern "C" fn(*const u8) -> !;`
    let Item::TypeAlias(ta) = &out.program.items[7] else {
        panic!("expected TypeAlias");
    };
    assert!(matches!(
        &ta.ty,
        Some(Ty::FnPtr {
            is_unsafe: true,
            abi: Some(abi),
            ret: Some(ret),
            ..
        }) if abi == "C" && matches!(ret.as_ref(), Ty::Never(_))
    ));
}

#[test]
fn recovers_from_multiple_syntax_errors_without_panicking() {
    let src = r#"
fn first_broken( {
    let x = ;
}

fn valid_middle() -> i32 {
    1 + 2
}

fn second_broken() {
    let y = 1 + ;
    let z = "unterminated;
}
"#;
    let out = parse(src);
    assert!(
        out.errors.len() >= 3,
        "expected multiple syntax errors, got: {:?}",
        out.errors
    );
    // All 3 functions should still appear in the recovered AST!
    assert_eq!(out.program.items.len(), 3);
    assert!(matches!(&out.program.items[1], Item::Fn(f) if f.name == "valid_middle"));

    for err in &out.errors {
        assert!(err.span.end >= err.span.start);
        assert!(err.span.end as usize <= src.len());
    }
}

#[test]
fn parses_all_builtin_and_unknown_macros_with_exact_spans() {
    let src = r#"
fn macros(mut buf: String, x: Option<i32>) {
    let v1 = vec![1, 2, 3,];
    let v2 = vec![0; 10];
    let v3: Vec<i32> = vec![];
    let m1 = matches!(x, Some(n) if n > 0);
    let m2 = matches!(foo::<i32, String>(), Ok(_),);
    let m3 = matches!(1 < 2, true);
    let m4 = matches!(x as Option<i32>, Some(1 | 2));
    println!("a = {}, b = {b}", 1 + 2, b = 3);
    println!();
    eprintln!("err: {v1:?}");
    print!("no newline");
    let s = format!("x={x}", x = 42);
    write!(buf, "hi {}", 7);
    writeln!(buf);
    assert!(1 < 2);
    assert!(1 < 2, "failed: {}", 9);
    assert_eq!(1, 1);
    assert_ne!(1, 2, "not eq: {v}", v = 5);
    let _ = (v2, v3, m1, m2, m3, m4, s);
    custom_macro!(a b c);
    if true {
        todo!("later");
    } else if false {
        unreachable!("nope {}", 0);
    } else {
        panic!("boom");
    }
}
"#;

    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    let Item::Fn(f) = &out.program.items[0] else {
        panic!("expected fn");
    };
    let body = f.body.as_ref().unwrap();

    // Check `vec![1, 2, 3,]`
    let Stmt::Let(l_v1) = &body.stmts[0] else {
        panic!("expected v1");
    };
    let Some(tine_syntax::ast::Expr::MacroCall(mc_v1)) = &l_v1.init else {
        panic!("expected vec!");
    };
    assert_eq!(mc_v1.delimiter, MacroDelimiter::Bracket);
    assert!(matches!(&mc_v1.args, MacroArgs::Exprs(e) if e.len() == 3));
    if let MacroArgs::Exprs(exprs) = &mc_v1.args {
        assert_eq!(out.source_map.snippet(exprs[0].span()), "1");
        assert_eq!(out.source_map.snippet(exprs[2].span()), "3");
    }

    // Check `vec![0; 10]`
    let Stmt::Let(l_v2) = &body.stmts[1] else {
        panic!("expected v2");
    };
    let Some(tine_syntax::ast::Expr::MacroCall(mc_v2)) = &l_v2.init else {
        panic!("expected vec! repeat");
    };
    match &mc_v2.args {
        MacroArgs::Repeat { value, count } => {
            assert_eq!(out.source_map.snippet(value.span()), "0");
            assert_eq!(out.source_map.snippet(count.span()), "10");
        }
        other => panic!("expected Repeat, got {other:?}"),
    }

    // Check `vec![]`
    let Stmt::Let(l_v3) = &body.stmts[2] else {
        panic!("expected v3");
    };
    let Some(tine_syntax::ast::Expr::MacroCall(mc_v3)) = &l_v3.init else {
        panic!("expected empty vec!");
    };
    assert!(matches!(&mc_v3.args, MacroArgs::Exprs(e) if e.is_empty()));

    // Check `matches!(foo::<i32, String>(), Ok(_),)`
    let Stmt::Let(l_m2) = &body.stmts[4] else {
        panic!("expected m2");
    };
    let Some(tine_syntax::ast::Expr::MacroCall(mc_m2)) = &l_m2.init else {
        panic!("expected matches!");
    };
    match &mc_m2.args {
        MacroArgs::Matches { expr, pat, guard } => {
            assert_eq!(out.source_map.snippet(expr.span()), "foo::<i32, String>()");
            assert_eq!(out.source_map.snippet(pat.span()), "Ok(_)");
            assert!(guard.is_none());
        }
        other => panic!("expected Matches, got {other:?}"),
    }

    // Check `matches!(1 < 2, true)`
    let Stmt::Let(l_m3) = &body.stmts[5] else {
        panic!("expected m3");
    };
    let Some(tine_syntax::ast::Expr::MacroCall(mc_m3)) = &l_m3.init else {
        panic!("expected m3 macro");
    };
    assert!(matches!(&mc_m3.args, MacroArgs::Matches { .. }));

    // Check `println!("a = {}, b = {b}", 1 + 2, b = 3);`
    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(mc_pr), true) = &body.stmts[7] else {
        panic!("expected println! stmt");
    };
    match &mc_pr.args {
        MacroArgs::Format {
            writer: None,
            template: Some(tpl),
            args,
            ..
        } => {
            assert_eq!(tpl, "a = {}, b = {b}");
            assert_eq!(args.len(), 2);
            assert_eq!(args[0].name, None);
            assert_eq!(out.source_map.snippet(args[0].value.span()), "1 + 2");
            assert_eq!(args[1].name.as_deref(), Some("b"));
            assert_eq!(out.source_map.snippet(args[1].value.span()), "3");
        }
        other => panic!("unexpected println args: {other:?}"),
    }

    // Check `write!(buf, "hi {}", 7)` and `writeln!(buf)`
    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(mc_wr), true) = &body.stmts[12] else {
        panic!("expected write!");
    };
    match &mc_wr.args {
        MacroArgs::Format {
            writer: Some(w),
            template: Some(tpl),
            args,
            ..
        } => {
            assert_eq!(out.source_map.snippet(w.span()), "buf");
            assert_eq!(tpl, "hi {}");
            assert_eq!(args.len(), 1);
        }
        other => panic!("unexpected write! args: {other:?}"),
    }

    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(mc_wrl), true) = &body.stmts[13] else {
        panic!("expected writeln!");
    };
    assert!(matches!(
        &mc_wrl.args,
        MacroArgs::Format {
            writer: Some(_),
            template: None,
            template_expr: None,
            args,
            ..
        } if args.is_empty()
    ));

    // Check `assert_ne!(1, 2, "not eq: {v}", v = 5)`
    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(mc_ane), true) = &body.stmts[17] else {
        panic!("expected assert_ne!");
    };
    match &mc_ane.args {
        MacroArgs::AssertEq {
            left,
            right,
            template: Some(tpl),
            args,
            ..
        } => {
            assert_eq!(out.source_map.snippet(left.span()), "1");
            assert_eq!(out.source_map.snippet(right.span()), "2");
            assert_eq!(tpl, "not eq: {v}");
            assert_eq!(args.len(), 1);
            assert_eq!(args[0].name.as_deref(), Some("v"));
        }
        other => panic!("unexpected assert_ne! args: {other:?}"),
    }

    // Check `custom_macro!(a b c)`
    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(mc_cust), true) = &body.stmts[19] else {
        panic!("expected custom_macro!");
    };
    assert_eq!(mc_cust.macro_name(), Some("custom_macro"));
    assert_eq!(mc_cust.args, MacroArgs::Raw("a b c".to_owned()));
}

#[test]
fn parses_macro_with_comments_and_nested_macros() {
    let src = r#"
fn f() {
    let x = vec![
        1, // comment one
        2, // comment two
    ];
    println!("nested: {:?}", vec![10, 20]);
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    let Item::Fn(f) = &out.program.items[0] else {
        panic!("expected fn");
    };
    let body = f.body.as_ref().unwrap();
    let Stmt::Expr(tine_syntax::ast::Expr::MacroCall(pr), true) = &body.stmts[1] else {
        panic!("expected println!");
    };
    let MacroArgs::Format { args, .. } = &pr.args else {
        panic!("expected format args");
    };
    let tine_syntax::ast::Expr::MacroCall(inner_vec) = &args[0].value else {
        panic!("expected nested vec!");
    };
    let MacroArgs::Exprs(elems) = &inner_vec.args else {
        panic!("expected vec! exprs");
    };
    // Verify nested macro span maps back to exact top-level source offsets!
    assert_eq!(out.source_map.snippet(elems[0].span()), "10");
    assert_eq!(out.source_map.snippet(elems[1].span()), "20");
}

#[test]
fn macro_tail_expr_without_semicolon_and_errors_inside_macros() {
    let valid_tail = "fn f() { println!(\"tail\") }";
    let out_tail = parse(valid_tail);
    assert!(out_tail.errors.is_empty(), "{:?}", out_tail.errors);
    let Item::Fn(f) = &out_tail.program.items[0] else {
        panic!("expected fn");
    };
    let body = f.body.as_ref().unwrap();
    assert!(body.tail_expr.is_some(), "tail_expr should be populated");
    assert!(matches!(
        body.tail_expr.as_deref(),
        Some(tine_syntax::ast::Expr::MacroCall(mc)) if mc.macro_name() == Some("println")
    ));

    let bad_macro = "fn f() { let v = vec![1 +, 2]; let m = matches!(x); }";
    let out_bad = parse(bad_macro);
    assert!(
        out_bad.errors.len() >= 2,
        "expected errors inside macros, got {:?}",
        out_bad.errors
    );
}

#[test]
fn source_map_line_col_and_utf8_snippets() {
    let src = "fn α() {\r\n    let s = \"🦀\";\n    return;\n}";
    let sm = SourceMap::new(src);
    assert_eq!(sm.line_count(), 4);
    assert_eq!(sm.line_text(1), Some("fn α() {"));
    assert_eq!(sm.line_text(2), Some("    let s = \"🦀\";"));
    assert_eq!(sm.line_text(3), Some("    return;"));
    assert_eq!(sm.line_text(4), Some("}"));
    assert_eq!(sm.line_text(0), None);
    assert_eq!(sm.line_text(5), None);

    let crab_offset = src.find('🦀').unwrap() as u32;
    let lc = sm.line_col(crab_offset);
    assert_eq!(lc.line, 2);
    assert_eq!(lc.col, 14); // 4 spaces + "let s = \"" (9) + 1 = 14
    // Stepping inside multi-byte UTF-8 char shouldn't panic:
    let _ = sm.line_col(crab_offset + 2);
    assert_eq!(sm.snippet(Span::new(crab_offset, crab_offset + 4)), "🦀");
}

#[test]
fn serde_round_trip_including_large_int_literals() {
    let src = r#"
pub fn big() -> u128 {
    let a = 340282366920938463463374607431768211455u128;
    let b = 3.14_f64;
    let _ = b;
    a
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "{:?}", out.errors);
    let json = serde_json::to_string(&out).expect("serialize ParseOutput");
    let decoded: tine_syntax::ParseOutput =
        serde_json::from_str(&json).expect("deserialize ParseOutput");
    assert_eq!(out, decoded);
}

#[test]
fn fragment_helper_parsers_work_without_ra_ap_syntax() {
    let (expr, errs) = parse_expr("a + b * 2");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(
        expr,
        Some(tine_syntax::ast::Expr::Binary { op: BinOp::Add, .. })
    ));

    let (exprs, errs) = parse_expr_list("1, x + 2, \"hi\"");
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(exprs.len(), 3);

    let (pat, errs) = parse_pat("Ok(Some(v)) | Err(v)");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(pat, Some(Pat::Or { .. })));

    let (ty, errs) = parse_ty("Vec<Option<&str>>");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(ty, Some(Ty::Path(_))));
}

#[test]
fn fuzz_resilience_on_arbitrary_malformed_inputs() {
    let weird_inputs = [
        "",
        "   \n\t ",
        "// just a comment",
        "fn",
        "fn () { let x: = ; }",
        "if { 1 }",
        "match { => }",
        "use a::{;",
        "impl Foo for",
        "struct S { f: }",
        "T: ~const",
        "\"unterminated",
        "'",
        "123.0e",
        "vec![",
        "matches!(",
        "matches!(x, )",
        "assert!()",
        "assert_eq!(1)",
        "write!()",
        "#[123]",
        "gen fn g() { yield 1; }",
        "fn a() { _ = 1; }",
    ];
    for input in weird_inputs {
        let out = parse(input);
        let _ = serde_json::to_string(&out).expect("must serialize even broken ASTs");
    }
    // Check `_ = 1;` and `gen fn g()` specifically:
    let out_under = parse("fn a() { _ = 1; }");
    assert!(out_under.errors.is_empty(), "{:?}", out_under.errors);
    let Item::Fn(fa) = &out_under.program.items[0] else {
        panic!("expected fn");
    };
    let Stmt::Expr(tine_syntax::ast::Expr::Binary { lhs, .. }, true) =
        &fa.body.as_ref().unwrap().stmts[0]
    else {
        panic!("expected assign to _");
    };
    assert!(matches!(lhs.as_ref(), tine_syntax::ast::Expr::Underscore(_)));

    let out_gen = parse("gen fn g() {}");
    assert!(out_gen.errors.is_empty(), "{:?}", out_gen.errors);
    assert!(matches!(&out_gen.program.items[0], Item::Fn(f) if f.is_gen_fn));
}

#[test]
fn comprehensive_edge_cases_ranges_patterns_types_use_trees_and_nested_items() {
    let src = r#"
use ::core::option::Option;
use crate::a::{self, b as c, sub::{X, Y::*}};
use {m1::A, m2::B as _};

fn complex<'a>(
    f1: fn(i32, &str) -> bool,
    f2: for<'b> fn(&'b str) -> &'b str,
    one_tup: (i32,),
    unit: (),
    arr: [u8; 4],
    slc: &[u8],
    cap: impl Iterator<Item = String> + use<'a>,
) {
    fn local_helper() {}
    if true {
        local_helper();
    }
    let _ = (f1, f2, one_tup, unit, arr, slc, cap);

    let r1 = ..;
    let r2 = 1..;
    let r3 = ..5;
    let r4 = ..=5;
    let r5 = 1..5;
    let r6 = 1..=5;
    let _ = (r1, r2, r3, r4, r5, r6);

    let x: i32 = -5;
    match x {
        -10..=-1 => {}
        0 => {}
        1.. => {}
    }

    let c = 'a';
    let _ = match c {
        'a'..='z' => true,
        _ => false,
    };

    let s = [1, 2, 3, 4];
    match s {
        [] => {}
        [head, tail @ ..] => {
            let _ = (head, tail);
        }
    }

    let nested_m = matches!(Some(4), Some(y) if y > 0 && matches!(y, 1..=10));
    let nested_v = vec![vec![1, 2], vec![3, 4]];
    let paren_v = vec!(10, 20);
    let brace_v = vec!{30, 40};
    let _ = (nested_m, nested_v, paren_v, brace_v);

    let opt: Option<i32> = Some(1);
    let Some(val): Option<i32> = opt else {
        return;
    };
    let _ = val;

    let tup = (1, 2, 3);
    let (first, ..) = tup;
    let _ = tup.0 + first;
    let _ = <Vec<i32> as IntoIterator>::into_iter(vec![1]);
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);

    // Check `use` trees
    let Item::Use(u0) = &out.program.items[0] else {
        panic!("expected use 0");
    };
    let f0 = u0.tree.flatten();
    assert!(f0[0].leading_colon);
    assert_eq!(f0[0].segments, vec!["core", "option", "Option"]);

    let Item::Use(u1) = &out.program.items[1] else {
        panic!("expected use 1");
    };
    let f1 = u1.tree.flatten();
    assert_eq!(f1.len(), 4);
    assert_eq!(f1[0].segments, vec!["crate", "a"]);
    assert_eq!(f1[1].segments, vec!["crate", "a", "b"]);
    assert_eq!(f1[1].alias.as_deref(), Some("c"));
    assert_eq!(f1[2].segments, vec!["crate", "a", "sub", "X"]);
    assert_eq!(f1[3].segments, vec!["crate", "a", "sub", "Y"]);
    assert!(f1[3].is_glob);

    let Item::Use(u2) = &out.program.items[2] else {
        panic!("expected use 2");
    };
    let f2 = u2.tree.flatten();
    assert_eq!(f2.len(), 2);
    assert_eq!(f2[0].segments, vec!["m1", "A"]);
    assert_eq!(f2[1].segments, vec!["m2", "B"]);
    assert_eq!(f2[1].alias.as_deref(), Some("_"));

    // Check complex fn types & local item & block-like stmt without semi
    let Item::Fn(f) = &out.program.items[3] else {
        panic!("expected fn complex");
    };
    assert!(matches!(
        &f.params[0],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::FnPtr { params, ret: Some(_), .. } if params.len() == 2)
    ));
    assert!(matches!(
        &f.params[1],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::For { lifetimes, .. } if lifetimes.len() == 1)
    ));
    assert!(matches!(
        &f.params[2],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::Tuple { elems, .. } if elems.len() == 1)
    ));
    assert!(matches!(
        &f.params[3],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::Unit(_))
    ));
    assert!(matches!(
        &f.params[4],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::Array { len: Some(_), .. })
    ));
    assert!(matches!(
        &f.params[5],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::Ref { inner, .. } if matches!(inner.as_ref(), Ty::Slice { .. }))
    ));
    assert!(matches!(
        &f.params[6],
        FnParam::Typed(tp) if matches!(&tp.ty, Ty::ImplTrait { bounds, .. } if bounds.len() == 2)
    ));

    let body = f.body.as_ref().unwrap();
    assert!(matches!(&body.stmts[0], Stmt::Item(it) if matches!(it.as_ref(), Item::Fn(lf) if lf.name == "local_helper")));
    assert!(matches!(
        &body.stmts[1],
        Stmt::Expr(tine_syntax::ast::Expr::If { .. }, false)
    ));
}

#[test]
fn qualified_self_type_anchor_lowering() {
    use tine_syntax::ast::Expr;

    let src = r#"
type Assoc = <[u8; 4] as MyTrait>::Item;
type Nested = <<A as B>::C as D>::E;

fn f() {
    let _ = <Vec<i32> as IntoIterator>::into_iter(vec![1]);
    let _ = <Vec<i32>>::new();
    let _: <[u8; 4] as MyTrait>::Item = 0;
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);

    // 1. `type Assoc = <[u8; 4] as MyTrait>::Item;`
    let Item::TypeAlias(ta0) = &out.program.items[0] else {
        panic!("expected TypeAlias Assoc");
    };
    let Some(Ty::Path(p0)) = &ta0.ty else {
        panic!("expected Ty::Path");
    };
    let qs0 = p0.qualified_self.as_ref().expect("expected qualified_self");
    assert!(matches!(qs0.ty.as_ref(), Ty::Array { .. }));
    let tr0 = qs0.as_trait.as_ref().expect("expected as_trait");
    assert_eq!(tr0.as_ident(), Some("MyTrait"));
    assert_eq!(p0.segment_names(), vec!["Item"]);
    assert_eq!(out.source_map.snippet(qs0.span), "<[u8; 4] as MyTrait>");

    // 2. `type Nested = <<A as B>::C as D>::E;`
    let Item::TypeAlias(ta1) = &out.program.items[1] else {
        panic!("expected TypeAlias Nested");
    };
    let Some(Ty::Path(p1)) = &ta1.ty else {
        panic!("expected Ty::Path");
    };
    let qs1 = p1.qualified_self.as_ref().expect("expected outer qualified_self");
    let Ty::Path(inner_p) = qs1.ty.as_ref() else {
        panic!("expected inner Ty::Path");
    };
    let inner_qs = inner_p
        .qualified_self
        .as_ref()
        .expect("expected inner qualified_self");
    assert!(matches!(inner_qs.ty.as_ref(), Ty::Path(p) if p.as_ident() == Some("A")));
    assert_eq!(
        inner_qs.as_trait.as_ref().and_then(|p| p.as_ident()),
        Some("B")
    );
    assert_eq!(inner_p.segment_names(), vec!["C"]);
    assert_eq!(qs1.as_trait.as_ref().and_then(|p| p.as_ident()), Some("D"));
    assert_eq!(p1.segment_names(), vec!["E"]);

    // 3. `<Vec<i32> as IntoIterator>::into_iter(...)` and `<Vec<i32>>::new()`
    let Item::Fn(f) = &out.program.items[2] else {
        panic!("expected fn f");
    };
    let body = f.body.as_ref().unwrap();
    let Stmt::Let(l0) = &body.stmts[0] else {
        panic!("expected let 0");
    };
    let Some(Expr::Call { callee, .. }) = &l0.init else {
        panic!("expected Call");
    };
    let Expr::Path(call_p0) = callee.as_ref() else {
        panic!("expected callee Path");
    };
    let call_qs0 = call_p0.qualified_self.as_ref().unwrap();
    assert!(matches!(call_qs0.ty.as_ref(), Ty::Path(p) if p.segments[0].ident == "Vec"));
    assert_eq!(
        call_qs0.as_trait.as_ref().and_then(|p| p.as_ident()),
        Some("IntoIterator")
    );
    assert_eq!(call_p0.segment_names(), vec!["into_iter"]);

    let Stmt::Let(l1) = &body.stmts[1] else {
        panic!("expected let 1");
    };
    let Some(Expr::Call { callee: callee1, .. }) = &l1.init else {
        panic!("expected Call");
    };
    let Expr::Path(call_p1) = callee1.as_ref() else {
        panic!("expected callee1 Path");
    };
    let call_qs1 = call_p1.qualified_self.as_ref().unwrap();
    assert!(matches!(call_qs1.ty.as_ref(), Ty::Path(p) if p.segments[0].ident == "Vec"));
    assert!(call_qs1.as_trait.is_none());
    assert_eq!(call_p1.segment_names(), vec!["new"]);

    // 4. Malformed type anchors must recover cleanly without panicking.
    let (ty_missing_self, errs1) = parse_ty("< as Trait>::Assoc");
    assert!(!errs1.is_empty());
    let Some(Ty::Path(p_err1)) = ty_missing_self else {
        panic!("expected recovered Ty::Path");
    };
    let qs_err1 = p_err1.qualified_self.as_ref().unwrap();
    assert!(matches!(qs_err1.ty.as_ref(), Ty::Error(_)));

    let (ty_missing_trait, errs_mt) = parse_ty("<T as >::Assoc");
    assert!(!errs_mt.is_empty());
    let Some(Ty::Path(p_err_mt)) = ty_missing_trait else {
        panic!("expected recovered Ty::Path");
    };
    let qs_err_mt = p_err_mt.qualified_self.as_ref().unwrap();
    assert!(matches!(qs_err_mt.ty.as_ref(), Ty::Path(p) if p.as_ident() == Some("T")));
    assert!(qs_err_mt.as_trait.is_none());

    let (ty_bad_trait, errs2) = parse_ty("<T as ()>::Assoc");
    assert!(!errs2.is_empty());
    let Some(Ty::Path(p_err2)) = ty_bad_trait else {
        panic!("expected recovered Ty::Path");
    };
    let qs_err2 = p_err2.qualified_self.as_ref().unwrap();
    assert!(matches!(qs_err2.ty.as_ref(), Ty::Path(p) if p.as_ident() == Some("T")));
    assert!(qs_err2.as_trait.is_none());
}

#[test]
fn lowers_new_ra_ap_syntax_0_370_unsupported_constructs_losslessly() {
    use tine_syntax::ast::Expr;

    let src = r#"
type Bounded = k#pattern_type(u8 is 0..10);
type BoundedBuiltin = builtin#pattern_type(i32 is 1..=5);

fn unsupported_items() {
    let a = k#cfg(any(true, x = "y"));
    let b = builtin#cfg(unix);
    let c = k#include_bytes;
    let d = builtin#include_bytes;

    let k#cfg(unix) = true;
    let builtin#cfg(all()) = true;
    let k#deref(_) = 1;
    let builtin#deref(inner) = 2;
    let (!p | !&0) = ();
    let !null = ();
    let _ = (a, b, c, d);
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);

    // Types: Type::PatternType
    let Item::TypeAlias(ta0) = &out.program.items[0] else {
        panic!("expected TypeAlias Bounded");
    };
    assert!(matches!(
        &ta0.ty,
        Some(Ty::Unsupported { kind, text, span })
            if kind == "pattern_type"
            && out.source_map.snippet(*span) == text
            && text.contains("u8 is 0..10")
    ));

    let Item::TypeAlias(ta1) = &out.program.items[1] else {
        panic!("expected TypeAlias BoundedBuiltin");
    };
    assert!(matches!(
        &ta1.ty,
        Some(Ty::Unsupported { kind, text, span })
            if kind == "pattern_type"
            && out.source_map.snippet(*span) == text
    ));

    let Item::Fn(f) = &out.program.items[2] else {
        panic!("expected fn");
    };
    let body = f.body.as_ref().unwrap();

    // Expr::CfgPredExpr and Expr::IncludeBytesExpr
    let expected_exprs = [
        (0, "cfg_pred"),
        (1, "cfg_pred"),
        (2, "include_bytes"),
        (3, "include_bytes"),
    ];
    for (idx, expected_kind) in expected_exprs {
        let Stmt::Let(ls) = &body.stmts[idx] else {
            panic!("expected let stmt {idx}");
        };
        match &ls.init {
            Some(Expr::Unsupported { kind, text, span }) => {
                assert_eq!(kind, expected_kind);
                assert_eq!(out.source_map.snippet(*span), text);
            }
            other => panic!("expected Expr::Unsupported at stmt {idx}, got {other:?}"),
        }
    }

    // Pat::CfgPredPat, Pat::DerefPat, Pat::NotNull
    let expected_pats = [
        (4, "cfg_pred_pat"),
        (5, "cfg_pred_pat"),
        (6, "deref_pat"),
        (7, "deref_pat"),
        (9, "not_null_pat"),
    ];
    for (idx, expected_kind) in expected_pats {
        let Stmt::Let(ls) = &body.stmts[idx] else {
            panic!("expected let stmt {idx}");
        };
        match &ls.pat {
            Pat::Unsupported { kind, text, span } => {
                assert_eq!(kind, expected_kind);
                assert_eq!(out.source_map.snippet(*span), text);
            }
            other => panic!("expected Pat::Unsupported at stmt {idx}, got {other:?}"),
        }
    }

    // `let (!p | !&0) = ();` -> Pat::Or containing Pat::Unsupported("not_null_pat")
    let Stmt::Let(or_let) = &body.stmts[8] else {
        panic!("expected or_let");
    };
    let Pat::Paren { pat: inner_or, .. } = &or_let.pat else {
        panic!("expected Paren pat, got {:?}", or_let.pat);
    };
    let Pat::Or { pats, .. } = inner_or.as_ref() else {
        panic!("expected Or pat, got {:?}", inner_or);
    };
    assert_eq!(pats.len(), 2);
    assert!(matches!(&pats[0], Pat::Unsupported { kind, .. } if kind == "not_null_pat"));
    assert!(matches!(&pats[1], Pat::Unsupported { kind, .. } if kind == "not_null_pat"));

    // Serde round-trip works for all new Unsupported AST nodes.
    let json = serde_json::to_string(&out).expect("serialize");
    let decoded: tine_syntax::ParseOutput = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(out, decoded);

    // Fragment helpers and malformed `!` pattern recovery.
    let (e, errs) = parse_expr("k#cfg(unix)");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(e, Some(Expr::Unsupported { kind, .. }) if kind == "cfg_pred"));

    let (e2, errs) = parse_expr("k#include_bytes");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(e2, Some(Expr::Unsupported { kind, .. }) if kind == "include_bytes"));

    let (p, errs) = parse_pat("k#deref(x)");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(p, Some(Pat::Unsupported { kind, .. }) if kind == "deref_pat"));

    let (p_bad, errs_bad) = parse_pat("!");
    assert!(!errs_bad.is_empty());
    assert!(matches!(p_bad, Some(Pat::Unsupported { kind, .. }) if kind == "not_null_pat"));

    let (ty, errs) = parse_ty("k#pattern_type(u8 is 0..10)");
    assert!(errs.is_empty(), "{errs:?}");
    assert!(matches!(ty, Some(Ty::Unsupported { kind, .. }) if kind == "pattern_type"));
}

#[test]
fn parses_chained_let_guards_in_match_arms_and_if_while() {
    use tine_syntax::ast::Expr;

    let src = r#"
struct Foo {
    a: i32,
}

fn check(opt: Option<i32>, other: Option<i32>, third: Option<i32>, flag: bool) -> i32 {
    if let Some(a) = opt && let Some(b) = other && a == b {
        return a;
    }
    while let Some(v) = opt && v > 0 {
        break;
    }
    let m_ok = matches!(opt, Some(x) if let Some(y) = other && y > x);
    let _ = m_ok;
    match opt {
        Some(x) if let Some(y) = other && y > x => y,
        Some(x) if flag && let Some(y) = other && let Some(z) = third && y == z => y + z,
        _ if let Foo { a } = Foo { a: 1 } => a,
        _ => 0,
    }
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);

    let Item::Fn(f) = &out.program.items[1] else {
        panic!("expected fn check");
    };
    let body = f.body.as_ref().unwrap();

    // `if let Some(a) = opt && let Some(b) = other && a == b`
    let Stmt::Expr(Expr::If { cond, .. }, false) = &body.stmts[0] else {
        panic!("expected if expr");
    };
    assert!(matches!(
        cond.as_ref(),
        Expr::Binary {
            op: BinOp::And,
            lhs,
            ..
        } if matches!(lhs.as_ref(), Expr::Binary { op: BinOp::And, .. })
    ));

    // `matches!(opt, Some(x) if let Some(y) = other && y > x)`
    let Stmt::Let(m_let) = &body.stmts[2] else {
        panic!("expected let m_ok");
    };
    let Some(Expr::MacroCall(mc)) = &m_let.init else {
        panic!("expected matches! macro");
    };
    let MacroArgs::Matches { guard, .. } = &mc.args else {
        panic!("expected MacroArgs::Matches");
    };
    let g = guard.as_ref().expect("expected matches! guard");
    assert!(matches!(
        g.as_ref(),
        Expr::Binary {
            op: BinOp::And,
            lhs,
            ..
        } if matches!(lhs.as_ref(), Expr::Let { .. })
    ));

    // Tail `match opt { ... }`
    let Some(Expr::Match { arms, .. }) = body.tail_expr.as_deref() else {
        panic!("expected tail match");
    };
    assert_eq!(arms.len(), 4);

    // Arm 0: `Some(x) if let Some(y) = other && y > x`
    let g0 = arms[0].guard.as_ref().expect("arm 0 guard");
    assert!(matches!(
        g0,
        Expr::Binary {
            op: BinOp::And,
            lhs,
            rhs,
            ..
        } if matches!(lhs.as_ref(), Expr::Let { .. })
            && matches!(rhs.as_ref(), Expr::Binary { op: BinOp::Gt, .. })
    ));

    // Arm 1: `Some(x) if flag && let Some(y) = other && let Some(z) = third && y == z`
    let g1 = arms[1].guard.as_ref().expect("arm 1 guard");
    assert!(matches!(
        g1,
        Expr::Binary {
            op: BinOp::And,
            lhs,
            rhs,
            ..
        } if matches!(lhs.as_ref(), Expr::Binary { op: BinOp::And, .. })
            && matches!(rhs.as_ref(), Expr::Binary { op: BinOp::Eq, .. })
    ));

    // Arm 2: `_ if let Foo { a } = Foo { a: 1 }`
    let g2 = arms[2].guard.as_ref().expect("arm 2 guard");
    assert!(matches!(
        g2,
        Expr::Let { pat, expr, .. }
            if matches!(pat.as_ref(), Pat::Struct { .. })
            && matches!(expr.as_ref(), Expr::StructLit { .. })
    ));
}

#[test]
fn parses_assert_matches_macro_variants_and_rejects_if_let_guards() {
    use tine_syntax::ast::Expr;

    let src = r#"
fn ok_cases(x: Option<i32>, other: Option<i32>) {
    assert_matches!(x, Some(v));
    std::assert_matches!(x, Some(v) if v > 0, "got {}", v);
    core::assert_matches!(foo::<i32, String>(), Ok(v) if v > 0, "bad: {label}", label = 1,);
    ::std::assert_matches!(x, Some(_));
    assert_matches!(x, Some(_),);
    assert_matches!(x, Some(v) if v > 0,);
    assert_matches!(x, Some(v) if if let Some(y) = other { y == v } else { false });
    user_mod::assert_matches!(x, Some(v));
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    let Item::Fn(f) = &out.program.items[0] else {
        panic!("expected fn");
    };
    let body = f.body.as_ref().unwrap();
    assert_eq!(body.stmts.len(), 8);

    // 0: `assert_matches!(x, Some(v));`
    let Stmt::Expr(Expr::MacroCall(mc0), true) = &body.stmts[0] else {
        panic!("expected macro 0");
    };
    assert_eq!(mc0.macro_name(), Some("assert_matches"));
    match &mc0.args {
        MacroArgs::AssertMatches {
            expr,
            pat,
            guard,
            pat_text,
            template,
            template_span,
            template_expr,
            args,
        } => {
            assert_eq!(out.source_map.snippet(expr.span()), "x");
            assert_eq!(out.source_map.snippet(pat.span()), "Some(v)");
            assert!(guard.is_none());
            assert_eq!(pat_text, "Some(v)");
            assert!(template.is_none());
            assert!(template_span.is_none());
            assert!(template_expr.is_none());
            assert!(args.is_empty());
        }
        other => panic!("expected AssertMatches, got {other:?}"),
    }

    // 1: `std::assert_matches!(x, Some(v) if v > 0, "got {}", v);`
    let Stmt::Expr(Expr::MacroCall(mc1), true) = &body.stmts[1] else {
        panic!("expected macro 1");
    };
    assert_eq!(mc1.macro_name(), None);
    assert_eq!(mc1.path.joined_names(), "std::assert_matches");
    match &mc1.args {
        MacroArgs::AssertMatches {
            expr,
            pat,
            guard,
            pat_text,
            template,
            template_span,
            template_expr,
            args,
        } => {
            assert_eq!(out.source_map.snippet(expr.span()), "x");
            assert_eq!(out.source_map.snippet(pat.span()), "Some(v)");
            let g = guard.as_ref().expect("expected guard");
            assert_eq!(out.source_map.snippet(g.span()), "v > 0");
            assert_eq!(pat_text, "Some(v) if v > 0");
            assert_eq!(template.as_deref(), Some("got {}"));
            assert_eq!(
                out.source_map.snippet(template_span.expect("template span")),
                "\"got {}\""
            );
            assert!(template_expr.is_some());
            assert_eq!(args.len(), 1);
            assert!(args[0].name.is_none());
            assert_eq!(out.source_map.snippet(args[0].value.span()), "v");
        }
        other => panic!("expected AssertMatches, got {other:?}"),
    }

    // 2: `core::assert_matches!(foo::<i32, String>(), Ok(v) if v > 0, "bad: {label}", label = 1,);`
    let Stmt::Expr(Expr::MacroCall(mc2), true) = &body.stmts[2] else {
        panic!("expected macro 2");
    };
    assert_eq!(mc2.path.joined_names(), "core::assert_matches");
    match &mc2.args {
        MacroArgs::AssertMatches {
            expr,
            pat,
            guard,
            pat_text,
            template,
            args,
            ..
        } => {
            assert_eq!(out.source_map.snippet(expr.span()), "foo::<i32, String>()");
            assert_eq!(out.source_map.snippet(pat.span()), "Ok(v)");
            assert!(guard.is_some());
            assert_eq!(pat_text, "Ok(v) if v > 0");
            assert_eq!(template.as_deref(), Some("bad: {label}"));
            assert_eq!(args.len(), 1);
            assert_eq!(args[0].name.as_deref(), Some("label"));
            assert_eq!(out.source_map.snippet(args[0].value.span()), "1");
        }
        other => panic!("expected AssertMatches, got {other:?}"),
    }

    // 3: `::std::assert_matches!(x, Some(_));`
    let Stmt::Expr(Expr::MacroCall(mc3), true) = &body.stmts[3] else {
        panic!("expected macro 3");
    };
    assert!(matches!(
        &mc3.args,
        MacroArgs::AssertMatches { pat_text, template: None, .. } if pat_text == "Some(_)"
    ));

    // 4: `assert_matches!(x, Some(_),);`
    let Stmt::Expr(Expr::MacroCall(mc4), true) = &body.stmts[4] else {
        panic!("expected macro 4");
    };
    match &mc4.args {
        MacroArgs::AssertMatches {
            expr,
            pat,
            guard,
            pat_text,
            template,
            template_span,
            template_expr,
            args,
        } => {
            assert_eq!(out.source_map.snippet(expr.span()), "x");
            assert_eq!(out.source_map.snippet(pat.span()), "Some(_)");
            assert!(guard.is_none());
            assert_eq!(pat_text, "Some(_)");
            assert!(template.is_none());
            assert!(template_span.is_none());
            assert!(template_expr.is_none());
            assert!(args.is_empty());
        }
        other => panic!("expected AssertMatches, got {other:?}"),
    }

    // 5: `assert_matches!(x, Some(v) if v > 0,);`
    let Stmt::Expr(Expr::MacroCall(mc5), true) = &body.stmts[5] else {
        panic!("expected macro 5");
    };
    assert!(matches!(
        &mc5.args,
        MacroArgs::AssertMatches {
            guard: Some(_),
            pat_text,
            template: None,
            template_expr: None,
            args,
            ..
        } if pat_text == "Some(v) if v > 0" && args.is_empty()
    ));

    // 6: `assert_matches!(x, Some(v) if if let Some(y) = other { y == v } else { false });`
    let Stmt::Expr(Expr::MacroCall(mc6), true) = &body.stmts[6] else {
        panic!("expected macro 6");
    };
    assert!(matches!(
        &mc6.args,
        MacroArgs::AssertMatches {
            guard: Some(g),
            ..
        } if matches!(g.as_ref(), Expr::If { .. })
    ));

    // 7: `user_mod::assert_matches!(x, Some(v));` falls back to Raw
    let Stmt::Expr(Expr::MacroCall(mc7), true) = &body.stmts[7] else {
        panic!("expected macro 7");
    };
    assert_eq!(mc7.args, MacroArgs::Raw("x, Some(v)".to_owned()));

    // Error case 1: direct `if let` guard
    let err_if_let = "fn f(x: Option<i32>, other: Option<i32>) { assert_matches!(x, Some(v) if let Some(y) = other); }";
    let out_e1 = parse(err_if_let);
    assert_eq!(out_e1.errors.len(), 1, "expected 1 error, got {:?}", out_e1.errors);
    assert_eq!(
        out_e1.source_map.snippet(out_e1.errors[0].span),
        "if let Some(y) = other"
    );

    // Error case 2: `if ... && let ...` guard chain with format tail
    let err_let_chain = r#"fn f(x: Option<i32>, flag: bool, other: Option<i32>) { std::assert_matches!(x, Some(v) if flag && let Some(y) = other, "got {}", v); }"#;
    let out_e2 = parse(err_let_chain);
    assert_eq!(out_e2.errors.len(), 1, "expected 1 error, got {:?}", out_e2.errors);
    assert_eq!(
        out_e2.source_map.snippet(out_e2.errors[0].span),
        "if flag && let Some(y) = other"
    );

    // Error cases 3-5: missing comma, missing pattern after comma, double comma in tail
    for bad in [
        "fn f(x: Option<i32>) { assert_matches!(x); }",
        "fn f(x: Option<i32>) { assert_matches!(x,); }",
        r#"fn f(x: Option<i32>) { assert_matches!(x, Some(_), "msg",,); }"#,
    ] {
        let bad_out = parse(bad);
        assert!(
            bad_out.has_errors(),
            "expected syntax error for `{bad}`, got none"
        );
    }
}

#[test]
fn humanizes_syntax_kind_tokens_and_suppresses_cascading_errors() {
    let cases = [
        ("fn f() { let x = v[0; }", "']'"),
        ("fn f() { let v = [1, 2; }", "','"),
        ("fn f() { let x = foo(1, 2; }", "')'"),
        ("fn f() { let a = 1\nlet b = 2; }", "';'"),
        ("fn f() { match x { 1 => 2, 3 4 } }", "'=>'"),
        ("struct S { a i32 }", "':'"),
        ("fn f(x: i32 y: i32) {}", "`,`"),
        ("fn f() -> { 1 }", "type"),
        ("fn f() { let (a b) = (1, 2); }", "expected ','"),
        ("fn f() { let [a b] = [1, 2]; }", "expected ',', got identifier"),
    ];
    for (src, expected_needle) in cases {
        let out = parse(src);
        assert!(out.has_errors(), "expected error for `{src}`");
        for err in &out.errors {
            for raw in [
                "COMMA",
                "R_BRACK",
                "L_BRACK",
                "SEMICOLON",
                "COLON",
                "R_PAREN",
                "L_PAREN",
                "L_CURLY",
                "R_CURLY",
                "FAT_ARROW",
                "THIN_ARROW",
                "IDENT",
            ] {
                assert!(
                    !err.message.contains(raw),
                    "raw SyntaxKind `{raw}` leaked in `{}` for `{src}`",
                    err.message
                );
            }
        }
        assert!(
            out.errors.iter().any(|e| e.message.contains(expected_needle)),
            "expected `{expected_needle}` in errors for `{src}`, got: {:?}",
            out.errors
        );
    }

    // Missing delimiter in a single statement must not flood with cascading errors.
    let missing_rbrack = "fn f() {\n    let v = [1, 2, 3;\n    let y = 4;\n}\n";
    let out_rbrack = parse(missing_rbrack);
    assert_eq!(
        out_rbrack.errors.len(),
        1,
        "expected single non-cascading error for missing `]`, got: {:?}",
        out_rbrack.errors
    );

    let missing_rparen = "fn f() {\n    let x = foo(1, 2;\n    let y = 3;\n}\n";
    let out_rparen = parse(missing_rparen);
    assert_eq!(
        out_rparen.errors.len(),
        1,
        "expected single non-cascading error for missing `)`, got: {:?}",
        out_rparen.errors
    );

    let missing_semi = "fn f() {\n    let x = 1\n    let y = 2;\n}\n";
    let out_semi = parse(missing_semi);
    assert_eq!(
        out_semi.errors.len(),
        1,
        "expected single non-cascading error for missing `;`, got: {:?}",
        out_semi.errors
    );

    let missing_macro_rbrack = "fn f() {\n    let v = vec![1, 2;\n    let y = 3;\n}\n";
    let out_macro = parse(missing_macro_rbrack);
    assert_eq!(
        out_macro.errors.len(),
        1,
        "expected single non-cascading error for missing `]` in vec!, got: {:?}",
        out_macro.errors
    );
}

#[test]
fn attr_meta_list_items_handles_chars_lifetimes_raw_strings_and_comments() {
    use tine_syntax::ast::Attr;

    let make_attr = |inner: &str| Attr {
        is_inner: false,
        name: "custom".to_owned(),
        tokens_text: format!("({inner})"),
        raw_text: format!("#[custom({inner})]"),
        span: Span::new(0, 0),
    };

    // Char literals, byte/C strings, and raw strings containing commas and quotes.
    let attr1 = make_attr(
        r###"',', '\'', '\\', b',', b'\'', '\x2c', '\u{2c}', '🦀', "a, \"b\", c", b"d, e", c"f, g", r"h, i", r#"j, "k", l"#, br##"m, "#n"##, cr#"o, p"#"###,
    );
    assert_eq!(
        attr1.meta_list_items().unwrap(),
        vec![
            "','",
            r"'\''",
            r"'\\'",
            "b','",
            r"b'\''",
            r"'\x2c'",
            r"'\u{2c}'",
            "'🦀'",
            r#""a, \"b\", c""#,
            r#"b"d, e""#,
            r#"c"f, g""#,
            r#"r"h, i""#,
            r###"r#"j, "k", l"#"###,
            r###"br##"m, "#n"##"###,
            r###"cr#"o, p"#"###,
        ]
    );

    // Rust lifetimes (e.g. `'a, 'b`) must NOT be confused with char literals.
    let attr_lt = make_attr("'a, 'b, (&'a str, &'b mut i32), T: 'a + 'b, r#type, r#match");
    assert_eq!(
        attr_lt.meta_list_items().unwrap(),
        vec![
            "'a",
            "'b",
            "(&'a str, &'b mut i32)",
            "T: 'a + 'b",
            "r#type",
            "r#match",
        ]
    );

    // Line comments and nested block comments containing commas and quotes.
    let attr_comments = make_attr(
        "first, // line, comment \"with, quotes'\nsecond /* nested /* , \" */ , */ , third",
    );
    assert_eq!(
        attr_comments.meta_list_items().unwrap(),
        vec![
            "first",
            "// line, comment \"with, quotes'\nsecond /* nested /* , \" */ , */",
            "third",
        ]
    );

    // Parse real source attributes containing comments and strings.
    let src = r#"
#[allow(dead_code, /* unused, var */ clippy::needless_return, // tail, comment
    unused_variables)]
#[doc = "ok"]
fn f() {}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    let Item::Fn(f) = &out.program.items[0] else {
        panic!("expected fn");
    };
    let items = f.attrs[0].meta_list_items().unwrap();
    assert_eq!(items.len(), 3);
    assert_eq!(items[0], "dead_code");
    assert!(items[1].ends_with("clippy::needless_return"));
    assert!(items[2].ends_with("unused_variables"));

    // Unclosed string/raw-string/block-comment must never panic.
    let _ = make_attr(r#"a, "unclosed, b"#).meta_list_items();
    let _ = make_attr(r#"a, r#"unclosed, b"#).meta_list_items();
    let _ = make_attr("a, /* unclosed, b").meta_list_items();
}

#[test]
fn parses_qualified_builtin_macros_and_excludes_disallowed_ones() {
    use tine_syntax::ast::Expr;

    let src = r#"
fn qualified(mut buf: String, x: Option<i32>) {
    std::println!("a = {}", 1);
    std::eprintln!("b = {}", 2);
    std::print!("c");
    let s1 = std::format!("d = {}", 3);
    let v1 = std::vec![1, 2, 3];
    let m1 = std::matches!(x, Some(n) if n > 0);
    std::assert!(1 < 2, "nope");
    std::assert_eq!(1, 1);
    std::assert_ne!(1, 2);
    std::write!(buf, "w={}", 4);
    std::writeln!(buf);
    core::assert!(true);
    let m2 = core::matches!(x, None);
    ::core::assert_eq!(2, 2);
    let v2 = alloc::vec![0; 5];
    let s2 = ::alloc::format!("hi");
    tine_std::prelude::assert_matches!(x, Some(v) if v > 0);
    ::tine_std::prelude::assert_matches!(x, None);
    tine_std::prelude::println!("ok");
    let _ = (s1, v1, m1, m2, v2, s2);
    if false {
        std::panic!("p");
    } else if false {
        std::unreachable!("u");
    } else if false {
        std::todo!("t");
    }
    // Disallowed / non-built-in macros remain Raw with builtin_macro_name() == None.
    let _ = cfg_select! { unix => 1, _ => 2 };
    let _ = std::cfg_select! { unix => 1, _ => 2 };
    debug_assert_matches!(x, Some(_));
    core::debug_assert_matches!(x, Some(_));
    eprint!("x");
    std::eprint!("x");
    dbg!(42);
    std::dbg!(42);
    unimplemented!("u");
    std::unimplemented!("u");
    user_mod::println!("user");
}
"#;
    let out = parse(src);
    assert!(out.errors.is_empty(), "unexpected errors: {:?}", out.errors);
    let Item::Fn(f) = &out.program.items[0] else {
        panic!("expected fn");
    };
    let stmts = &f.body.as_ref().unwrap().stmts;

    let extract_mc = |idx: usize| -> &tine_syntax::ast::MacroCall {
        match &stmts[idx] {
            Stmt::Expr(Expr::MacroCall(mc), _) => mc,
            Stmt::Let(ls) => match ls.init.as_ref().unwrap() {
                Expr::MacroCall(mc) => mc,
                other => panic!("stmt {idx} expected MacroCall init, got {other:?}"),
            },
            other => panic!("stmt {idx} expected MacroCall, got {other:?}"),
        }
    };

    assert_eq!(extract_mc(0).path.joined_names(), "std::println");
    assert_eq!(extract_mc(0).builtin_macro_name(), Some("println"));
    assert!(matches!(extract_mc(0).args, MacroArgs::Format { writer: None, .. }));

    assert_eq!(extract_mc(1).builtin_macro_name(), Some("eprintln"));
    assert!(matches!(extract_mc(1).args, MacroArgs::Format { .. }));

    assert_eq!(extract_mc(2).builtin_macro_name(), Some("print"));
    assert!(matches!(extract_mc(2).args, MacroArgs::Format { .. }));

    assert_eq!(extract_mc(3).builtin_macro_name(), Some("format"));
    assert!(matches!(extract_mc(3).args, MacroArgs::Format { .. }));

    assert_eq!(extract_mc(4).builtin_macro_name(), Some("vec"));
    assert!(matches!(&extract_mc(4).args, MacroArgs::Exprs(v) if v.len() == 3));

    assert_eq!(extract_mc(5).builtin_macro_name(), Some("matches"));
    assert!(matches!(extract_mc(5).args, MacroArgs::Matches { guard: Some(_), .. }));

    assert_eq!(extract_mc(6).builtin_macro_name(), Some("assert"));
    assert!(matches!(extract_mc(6).args, MacroArgs::Assert { .. }));

    assert_eq!(extract_mc(7).builtin_macro_name(), Some("assert_eq"));
    assert!(matches!(extract_mc(7).args, MacroArgs::AssertEq { .. }));

    assert_eq!(extract_mc(8).builtin_macro_name(), Some("assert_ne"));
    assert!(matches!(extract_mc(8).args, MacroArgs::AssertEq { .. }));

    assert_eq!(extract_mc(9).builtin_macro_name(), Some("write"));
    assert!(matches!(extract_mc(9).args, MacroArgs::Format { writer: Some(_), .. }));

    assert_eq!(extract_mc(10).builtin_macro_name(), Some("writeln"));
    assert!(matches!(extract_mc(10).args, MacroArgs::Format { writer: Some(_), .. }));

    assert_eq!(extract_mc(11).path.joined_names(), "core::assert");
    assert_eq!(extract_mc(11).builtin_macro_name(), Some("assert"));
    assert!(matches!(extract_mc(11).args, MacroArgs::Assert { .. }));

    assert_eq!(extract_mc(12).builtin_macro_name(), Some("matches"));
    assert!(matches!(extract_mc(12).args, MacroArgs::Matches { .. }));

    assert_eq!(extract_mc(13).path.joined_names(), "::core::assert_eq");
    assert_eq!(extract_mc(13).builtin_macro_name(), Some("assert_eq"));
    assert!(matches!(extract_mc(13).args, MacroArgs::AssertEq { .. }));

    assert_eq!(extract_mc(14).path.joined_names(), "alloc::vec");
    assert_eq!(extract_mc(14).builtin_macro_name(), Some("vec"));
    assert!(matches!(extract_mc(14).args, MacroArgs::Repeat { .. }));

    assert_eq!(extract_mc(15).path.joined_names(), "::alloc::format");
    assert_eq!(extract_mc(15).builtin_macro_name(), Some("format"));
    assert!(matches!(extract_mc(15).args, MacroArgs::Format { .. }));

    assert_eq!(
        extract_mc(16).path.joined_names(),
        "tine_std::prelude::assert_matches"
    );
    assert_eq!(extract_mc(16).builtin_macro_name(), Some("assert_matches"));
    assert!(matches!(extract_mc(16).args, MacroArgs::AssertMatches { .. }));

    assert_eq!(
        extract_mc(17).path.joined_names(),
        "::tine_std::prelude::assert_matches"
    );
    assert_eq!(extract_mc(17).builtin_macro_name(), Some("assert_matches"));
    assert!(matches!(extract_mc(17).args, MacroArgs::AssertMatches { .. }));

    assert_eq!(extract_mc(18).builtin_macro_name(), Some("println"));
    assert!(matches!(extract_mc(18).args, MacroArgs::Format { .. }));

    // Check `std::panic!`, `std::unreachable!`, `std::todo!` inside the `if` chain (stmt 20).
    let Stmt::Expr(Expr::If { then_branch, else_branch, .. }, false) = &stmts[20] else {
        panic!("expected if stmt");
    };
    let Stmt::Expr(Expr::MacroCall(mc_panic), true) = &then_branch.stmts[0] else {
        panic!("expected panic!");
    };
    assert_eq!(mc_panic.builtin_macro_name(), Some("panic"));
    assert!(matches!(mc_panic.args, MacroArgs::Format { .. }));
    let Some(Expr::If { then_branch: tb2, else_branch: Some(eb2), .. }) = else_branch.as_deref() else {
        panic!("expected else if");
    };
    let Stmt::Expr(Expr::MacroCall(mc_unreach), true) = &tb2.stmts[0] else {
        panic!("expected unreachable!");
    };
    assert_eq!(mc_unreach.builtin_macro_name(), Some("unreachable"));
    assert!(matches!(mc_unreach.args, MacroArgs::Format { .. }));
    let Expr::If { then_branch: tb3, .. } = eb2.as_ref() else {
        panic!("expected final else if");
    };
    let Stmt::Expr(Expr::MacroCall(mc_todo), true) = &tb3.stmts[0] else {
        panic!("expected todo!");
    };
    assert_eq!(mc_todo.builtin_macro_name(), Some("todo"));
    assert!(matches!(mc_todo.args, MacroArgs::Format { .. }));

    // Disallowed / non-built-in macros at stmts 21..=31.
    for idx in 21..=31 {
        let mc = extract_mc(idx);
        assert_eq!(
            mc.builtin_macro_name(),
            None,
            "expected disallowed macro `{}` at stmt {idx} to have builtin_macro_name() == None",
            mc.path.joined_names()
        );
        assert!(
            matches!(mc.args, MacroArgs::Raw(_)),
            "expected Raw args for `{}`",
            mc.path.joined_names()
        );
    }
}
