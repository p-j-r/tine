use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tine_bc::{
    BcFunction, BcModule, FORMAT_VERSION, FnIdx, Op, ScalarTy, compile_program,
};
use tine_check::hir::{BuiltinVariantKind, CheckedTy, IterKind, MethodReceiverKind};
use tine_check::{CapProfile, CheckOptions, check_source};
use tine_std::TineError;
use tine_std::collections::{HASHER_ID, HashMap as StdHashMap, HashSet as StdHashSet};
use tine_std::json::Value as JsonValue;
use tine_syntax::Span;
use tine_syntax::ast::BinOp;
use tine_vm::builtins::make_source_iter;
use tine_vm::format_and_traits::{ResolvedSlice, resolve_slice};
use tine_vm::iter::IterNode;
use tine_vm::{
    CapEntry, CapId, CapTable, HeapObj, LimitKind, MeteredHeap, Place, Value, Vm, VmError,
    VmLimits, VmOutcome, VmSnapshotData,
};

fn compile(src: &str) -> BcModule {
    let out = check_source(
        src,
        CheckOptions {
            require_entrypoint: true,
            ..CheckOptions::all()
        },
    );
    assert!(
        !out.has_errors(),
        "tine_check failed:\n{}",
        out.render("<test>")
    );
    compile_program(&out.program).expect("compile_program should succeed")
}

fn run_entry(src: &str, limits: VmLimits, allow_exec: bool) -> (VmOutcome, Vm) {
    let module = compile(src);
    let mut vm = Vm::new(module, allow_exec, limits).expect("Vm::new");
    let outcome = vm.run();
    (outcome, vm)
}

struct NoLocals;
impl tine_vm::format_and_traits::LocalReader for NoLocals {
    fn get_local(&self, _: usize, _: u16) -> Result<&Value, tine_vm::VmError> {
        Err(tine_vm::VmError::InvalidBytecode("no locals".into()))
    }
}

fn assert_ok_unit(vm: &Vm, outcome: VmOutcome) {
    match outcome {
        VmOutcome::Finished(Value::Heap(hid)) => match vm.heap.get(hid).expect("heap") {
            HeapObj::Result(Ok(Value::Unit)) => {}
            other => {
                let formatted = tine_vm::format_and_traits::format_debug(
                    &vm.module,
                    &vm.heap,
                    &NoLocals,
                    &Value::Heap(hid),
                )
                .unwrap_or_else(|_| format!("{other:?}"));
                panic!("expected Result::Ok(()), got {formatted} ({other:?})");
            }
        },
        other => panic!("expected Finished(Ok(())), got {other:?}\nstdout: {}", vm.stdout),
    }
}

#[test]
fn arithmetic_checked_and_panic_messages() {
    for (expr, expected_msg) in [
        ("let x: i32 = i32::MAX; let y: i32 = 1; let _ = x + y;", "attempt to add with overflow"),
        ("let x: i32 = i32::MIN; let y: i32 = 1; let _ = x - y;", "attempt to subtract with overflow"),
        ("let x: u8 = 200; let y: u8 = 2; let _ = x * y;", "attempt to multiply with overflow"),
        ("let x: i64 = 10; let y: i64 = 0; let _ = x / y;", "attempt to divide by zero"),
        ("let x: i32 = i32::MIN; let y: i32 = -1; let _ = x / y;", "attempt to divide with overflow"),
        ("let x: i64 = 10; let y: i64 = 0; let _ = x % y;", "divisor of zero"),
        ("let x: u32 = 1; let s: u32 = 32; let _ = x << s;", "attempt to shift left with overflow"),
        ("let x: i64 = i64::MIN; let _ = -x;", "attempt to negate with overflow"),
        (
            "let _ = i8::from_str_radix(\"10\", 1);",
            "from_ascii_bytes_radix: radix must lie in the range `[2, 36]` - found 1",
        ),
    ] {
        let src = format!(
            "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> {{ let _ = cx; {expr} Ok(()) }}"
        );
        let (out, _) = run_entry(&src, VmLimits::default(), false);
        assert!(
            matches!(out, VmOutcome::Panic(ref p) if p.message.contains(expected_msg)),
            "expected panic `{expected_msg}` for `{expr}`, got {out:?}"
        );
    }

    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let a = 200u8.checked_add(100);
            let b = 200u8.saturating_add(100);
            let c = 200u8.wrapping_add(100);
            let d = (-5i64).abs();
            assert!(a.is_none());
            assert_eq!(b, 255u8);
            assert_eq!(c, 44u8);
            print!("{d}");
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "5");
}

#[test]
fn as_casts_and_saturating_float() {
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let neg: i32 = -1;
            assert_eq!(neg as u8, 255u8);
            assert_eq!(neg as u32, 4294967295u32);
            assert_eq!(neg as i64, -1i64);
            assert_eq!(300u32 as u8, 44u8);
            assert_eq!(4294967295u32 as i32, -1i32);
            assert_eq!(1e30 as i32, i32::MAX);
            assert_eq!(-1e30 as u32, 0u32);
            assert_eq!((0.0 / 0.0) as i64, 0i64);
            assert_eq!(true as u8, 1u8);
            assert_eq!(65u8 as char, 'A');
            assert_eq!('A' as u32, 65u32);
            print!("ok");
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "ok");
}

#[test]
fn utf8_slicing_and_string_panics() {
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let s = "héllo";
            print!("{}", &s[0..3]);
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "hé");

    // Non-char boundary slice must return VmOutcome::Panic cleanly (not host panic!)
    let (out, _) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let s = "héllo";
            let _ = &s[1..2];
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert!(
        matches!(
            out,
            VmOutcome::Panic(ref p)
                if p.message.contains(
                    "end byte index 2 is not a char boundary; it is inside a multi-byte UTF-8 character"
                )
        ),
        "{out:?}"
    );

    let (out, _) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let s = "héllo";
            let _ = &s[2..3];
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert!(
        matches!(
            out,
            VmOutcome::Panic(ref p)
                if p.message.contains(
                    "start byte index 2 is not a char boundary; it is inside a multi-byte UTF-8 character"
                )
        ),
        "{out:?}"
    );

    // String::truncate non-char boundary
    let (out, _) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut s = String::from("hé");
            s.truncate(2);
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert!(matches!(out, VmOutcome::Panic(ref p) if p.message.contains("char_boundary")), "{out:?}");

    // Out-of-bounds slice
    let (out, _) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let s = "abc";
            let _ = &s[0..10];
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert!(matches!(out, VmOutcome::Panic(ref p) if p.message.contains("out of range")), "{out:?}");
}

#[test]
fn deterministic_hashmap_and_hashset_order_matches_tine_std() {
    let mut std_map: StdHashMap<String, i64> = StdHashMap::new();
    let mut std_set: StdHashSet<String> = StdHashSet::new();
    for (k, v) in [("delta", 4), ("alpha", 1), ("charlie", 3), ("bravo", 2), ("echo", 5)] {
        std_map.insert(k.to_string(), v);
        std_set.insert(k.to_string());
    }
    std_map.remove("alpha");
    std_map.insert("charlie".to_string(), 33);
    std_map.insert("foxtrot".to_string(), 6);
    std_set.remove("bravo");
    std_set.insert("foxtrot".to_string());

    let expected_map: String = std_map
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(",");
    let expected_set: String = std_set.iter().cloned().collect::<Vec<_>>().join(",");

    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        use tine_std::collections::{HashMap, HashSet};
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut m: HashMap<String, i64> = HashMap::new();
            let mut s: HashSet<String> = HashSet::new();
            for (k, v) in [("delta", 4i64), ("alpha", 1), ("charlie", 3), ("bravo", 2), ("echo", 5)] {
                m.insert(k.to_string(), v);
                s.insert(k.to_string());
            }
            m.remove("alpha");
            m.insert("charlie".to_string(), 33);
            m.insert("foxtrot".to_string(), 6);
            s.remove("bravo");
            s.insert("foxtrot".to_string());

            let mp = m.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
            let sp = s.iter().cloned().collect::<Vec<_>>().join(",");
            print!("{mp}|{sp}");
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_eq!(HASHER_ID, "siphash13-v1");
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, format!("{expected_map}|{expected_set}"));
}

#[test]
fn closures_captures_and_higher_order_functions() {
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        fn add_one(x: i64) -> i64 { x + 1 }
        fn apply(f: fn(i64) -> i64, x: i64) -> i64 { f(x) }

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let base = 10i64;
            let f_ref = |x: i64| x + base;

            let mut acc = 0i64;
            let mut f_mut = |x: i64| { acc += x; acc };
            assert_eq!(f_mut(3), 3);
            assert_eq!(f_mut(4), 7);

            let moved_vec = vec![100i64, 10i64];
            let f_move = move |d: i64| moved_vec[0] + moved_vec[1] + d;
            assert_eq!(f_move(5), 115);
            assert_eq!(f_move(-5), 105);

            let res = f_ref(acc) + apply(add_one, 10) + f_move(0);
            print!("{res}");
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    // acc=7, f_ref(7)=17, apply(add_one,10)=11, f_move(0)=110 => 138
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "138");
}

#[test]
fn iterators_adapters_sort_and_map_entry_non_recursive() {
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let nums = vec![1i64, 2, 3, 4, 5, 6];
            let mut sum_sq = 0i64;
            for (idx, val) in nums.iter()
                .copied()
                .filter(|x| *x % 2 == 0)
                .map(|x| x * 10)
                .inspect(|x| { let _ = x; })
                .rev()
                .take(2)
                .enumerate()
            {
                sum_sq += (idx as i64 + 1) * val;
            }
            assert_eq!(sum_sq, 140);

            let fm: Vec<i64> = vec![1i64, 2, 3, 4]
                .into_iter()
                .filter_map(|x| if x % 2 == 1 { Some(x * 3) } else { None })
                .flat_map(|x| vec![x, x + 1])
                .skip(1)
                .collect();
            assert_eq!(fm, vec![4i64, 9, 10]);

            let nested: Vec<i64> = vec![vec![1i64, 2], vec![], vec![3]].into_iter().flatten().collect();
            assert_eq!(nested, vec![1i64, 2, 3]);

            let z: Vec<(i64, &str)> = (1i64..4).zip(["a", "b"].into_iter().chain(["c"].into_iter())).collect();
            assert_eq!(z.len(), 3);

            let mut pk = vec![10i64, 20].into_iter().filter(|x| *x > 5).peekable();
            assert_eq!(*pk.peek().unwrap(), 10);
            assert_eq!(pk.next().unwrap(), 10);

            let mut words = vec!["pear".to_string(), "fig".to_string(), "apple".to_string(), "ki".to_string()];
            words.sort_by_key(|w| w.len());
            assert_eq!(words, vec!["ki".to_string(), "fig".to_string(), "pear".to_string(), "apple".to_string()]);
            words.sort_by(|a, b| b.cmp(a));

            let mut m: BTreeMap<String, i64> = BTreeMap::new();
            *m.entry("k".to_string()).or_insert_with(|| 5) += 2;
            m.entry("k".to_string()).and_modify(|v| *v *= 10);

            let ws: Vec<String> = vec![1i64, 2, 3].windows(2).map(|w| format!("{}-{}", w[0], w[1])).collect();
            let cs: Vec<String> = vec![1i64, 2, 3].chunks(2).map(|c| format!("{}", c.len())).collect();
            print!("{}|{}|{}|{}", words[0], m["k"], ws.join(","), cs.join(","));
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "pear|70|1-2,2-3|2,1");
}

#[test]
fn derives_traits_dyn_dispatch_places_and_control_flow() {
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
        struct Item {
            name: String,
            count: i64,
        }

        impl Item {
            fn name_ref(&self) -> &str {
                &self.name
            }
            fn bump(&mut self, delta: i64) {
                self.count += delta;
            }
        }

        trait Counter {
            fn value(&self) -> i64;
            fn inc(&mut self);
        }

        impl Counter for Item {
            fn value(&self) -> i64 { self.count }
            fn inc(&mut self) { self.count += 1; }
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut a = Item { name: "alpha".to_string(), count: 1 };
            let b = Item::default();
            assert!(a != b);
            a.bump(4);
            assert_eq!(a.name_ref(), "alpha");

            let mut map: HashMap<Item, i64> = HashMap::new();
            map.insert(a.clone(), 99);
            assert_eq!(map[&a], 99);

            let mut dyn_items: Vec<Box<dyn Counter>> = vec![Box::new(a), Box::new(b)];
            dyn_items[0].inc();
            dyn_items[1].inc();
            assert_eq!(dyn_items[0].value(), 6);
            assert_eq!(dyn_items[1].value(), 1);

            let mut v = vec![10i64, 20, 30, 40];
            {
                let sub = &mut v[1..3];
                sub[0] = 200;
            }
            let p = &mut v[2];
            *p += 5;

            let m_res = match v.as_slice() {
                [first, second, third, last] if *first == 10 || *first == 20 => {
                    *first + *second + *third + *last
                }
                _ => -1,
            };

            let brk = 'outer: loop {
                for i in 0..5 {
                    if i == 3 {
                        break 'outer i * 10;
                    }
                }
            };
            print!("{m_res}|{brk}");
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "285|30");
}

#[test]
fn tine_std_json_regex_diff_csv_path_hash() {
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        use tine_std::regex::Regex;
        use tine_std::{json, diff, csv, path, hash};

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut cfg: BTreeMap<String, i64> = BTreeMap::new();
            cfg.insert("port".to_string(), 8080);
            cfg.insert("workers".to_string(), 4);
            let raw = json::to_json_string(&cfg);
            let back: BTreeMap<String, i64> = json::from_json_str(&raw)?;
            assert_eq!(cfg, back);

            let dyn_v = json::parse("{\"a\":[10,20]}")?;
            assert!(dyn_v["missing"].is_null());
            assert_eq!(dyn_v["a"][1].as_i64().unwrap(), 20);

            let re = Regex::new("(\\w+)=(\\d+)")?;
            let cap = re.captures("foo=42 bar=7").unwrap();
            assert_eq!(cap.as_str(1).unwrap(), "foo");
            assert_eq!(cap.get(2).unwrap().text, "42");

            let patch = diff::unified_diff("one\ntwo\n", "one\nTWO\n", "a", "b");
            let patched = diff::apply_patch("one\ntwo\n", &patch)?;
            assert_eq!(patched, "one\nTWO\n");

            let rows = csv::parse("k,v\nx,1\n")?;
            assert_eq!(rows[1][1], "1");

            let p = path::normalize("src/./api/../main.rs")?;
            assert_eq!(p, "src/main.rs");
            assert_eq!(path::file_stem(&p).unwrap(), "main");
            assert_eq!(path::extension(&p).unwrap(), "rs");
            assert!(path::glob_match("src/*.rs", &p)?);

            let h1 = hash::sha256_str("tine");
            let h2 = hash::blake3_str("tine");
            print!("{}:{}", h1.len(), h2.len());
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "64:64");
}

#[test]
fn vm_limits_enforced_without_host_oom_or_stack_overflow() {
    // 1. Fuel exhaustion
    let (out, _) = run_entry(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx; loop {} }",
        VmLimits {
            max_fuel: 200,
            ..VmLimits::default()
        },
        false,
    );
    assert_eq!(out, VmOutcome::LimitExceeded(LimitKind::Fuel));

    // 2. Hostile memory precheck BEFORE Rust allocator panics
    for body in [
        "let _ = \"x\".repeat(10_000_000_000);",
        "let _ = vec![0u8; 10_000_000_000];",
        "let _ = String::with_capacity(10_000_000_000);",
        "let _ = Vec::<i64>::with_capacity(10_000_000_000);",
    ] {
        let src = format!(
            "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> {{ let _ = cx; {body} Ok(()) }}"
        );
        let (out, _) = run_entry(
            &src,
            VmLimits {
                max_memory_bytes: 1_000_000,
                ..VmLimits::default()
            },
            false,
        );
        assert_eq!(out, VmOutcome::LimitExceeded(LimitKind::Memory), "for `{body}`");
    }

    // 3. Recursion depth limit vs deep non-recursive guest execution
    let rec_src = r#"
        use tine_std::prelude::*;
        fn down(n: i64) -> i64 { if n == 0 { 0 } else { 1 + down(n - 1) } }
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            print!("{}", down(1200));
            Ok(())
        }
    "#;
    let (out, _) = run_entry(
        rec_src,
        VmLimits {
            max_recursion_depth: 50,
            ..VmLimits::default()
        },
        false,
    );
    assert_eq!(out, VmOutcome::LimitExceeded(LimitKind::RecursionDepth));

    let (out, vm) = run_entry(
        rec_src,
        VmLimits {
            max_recursion_depth: 2000,
            ..VmLimits::default()
        },
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "1200");

    // 4. Output bytes limit
    let (out, _) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            println!("{}", "aaaaaaaaaa");
            Ok(())
        }
        "#,
        VmLimits {
            max_output_bytes: 5,
            ..VmLimits::default()
        },
        false,
    );
    assert_eq!(out, VmOutcome::LimitExceeded(LimitKind::Output));
}

#[test]
fn suspension_resume_attenuation_shuffle_and_snapshot_roundtrip() {
    let src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let ro_err = cx.repo.write("x.txt", "hi").await;
        assert!(ro_err.is_err());

        let exec_err = cx.exec.run("ls", None).await;
        assert!(exec_err.is_err());

        let empty_all = join_all(Vec::new()).await;
        assert!(empty_all.is_empty());
        let empty_any = join_any(Vec::new()).await;
        assert!(empty_any.is_err());

        let txt = cx.repo.read_to_string("a.txt").await?;
        let t = cx.clock.now().await?;
        let mut arr = vec![10i64, 20, 30];
        cx.rand.shuffle(&mut arr).await?;
        print!("{txt}:{t}:{},{},{}", arr[0], arr[1], arr[2]);
        Ok(())
    }
    "#;
    let module = compile(src);
    let limits = VmLimits {
        default_max_host_calls: 10,
        ..VmLimits::default()
    };
    let mut vm = Vm::new(module.clone(), false, limits).expect("Vm::new");

    // Step 1: Must skip ro write, exec.run (!allow_exec), join_all([]), join_any([]) locally,
    // and suspend on exact repo.read_to_string("a.txt").
    let outcome1 = vm.run();
    match &outcome1 {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "repo");
            assert_eq!(req.method, "read_to_string");
            assert_eq!(req.args["path"], JsonValue::String("a.txt".to_string()));
        }
        other => panic!("expected HostCall(repo.read_to_string), got {other:?}"),
    }

    // Snapshot to JSON mid-suspension and verify mismatch guard + clean restore!
    let snap = VmSnapshotData::from_vm(&vm);
    let snap_json = serde_json::to_string(&snap).expect("serialize snap");
    let mut restored_snap: VmSnapshotData =
        serde_json::from_str(&snap_json).expect("deserialize snap");

    let bad_module = compile("use tine_std::prelude::*; pub async fn run(cx: Cx) -> Result<()> { let _ = cx; Ok(()) }");
    assert!(restored_snap.clone().into_vm(bad_module).is_err());

    restored_snap.hasher_id = "wrong-hasher".to_string();
    assert!(restored_snap.clone().into_vm(module.clone()).is_err());
    restored_snap.hasher_id = HASHER_ID.to_string();

    let mut vm2 = restored_snap.into_vm(module).expect("restore snap");

    // Resume call 1 -> expect clock.now
    let outcome2 = vm2.resume(Ok(JsonValue::String("hello".to_string())));
    match &outcome2 {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "clock");
            assert_eq!(req.method, "now");
        }
        other => panic!("expected HostCall(clock.now), got {other:?}"),
    }

    // Resume call 2 -> Fisher-Yates step i=2: rand.range("0", "3")
    let outcome3 = vm2.resume(Ok(JsonValue::Int(999)));
    match &outcome3 {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "rand");
            assert_eq!(req.method, "range");
            assert_eq!(req.args["low"], JsonValue::String("0".to_string()));
            assert_eq!(req.args["high"], JsonValue::String("3".to_string()));
        }
        other => panic!("expected HostCall(rand.range 0..3), got {other:?}"),
    }

    // Reply j=0 swaps idx 2 & 0 -> [30, 20, 10], then emits rand.range("0", "2")
    let outcome4 = vm2.resume(Ok(JsonValue::String("0".to_string())));
    match &outcome4 {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "rand");
            assert_eq!(req.method, "range");
            assert_eq!(req.args["low"], JsonValue::String("0".to_string()));
            assert_eq!(req.args["high"], JsonValue::String("2".to_string()));
        }
        other => panic!("expected HostCall(rand.range 0..2), got {other:?}"),
    }

    // Reply j=0 swaps idx 1 & 0 -> [20, 30, 10], then finishes!
    let final_out = vm2.resume(Ok(JsonValue::String("0".to_string())));
    assert_ok_unit(&vm2, final_out);
    assert_eq!(vm2.stdout, "hello:999:20,30,10");

    // Host call budget enforcement check
    let budget_src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let _ = cx.clock.now().await?;
        let _ = cx.clock.now().await?;
        Ok(())
    }
    "#;
    let mut vm_b = Vm::new(
        compile(budget_src),
        false,
        VmLimits {
            max_host_calls_per_cap: BTreeMap::from([("clock".to_string(), 1)]),
            ..VmLimits::default()
        },
    )
    .unwrap();
    assert!(matches!(vm_b.run(), VmOutcome::HostCall(_)));
    let second = vm_b.resume(Ok(JsonValue::Int(1)));
    assert_eq!(second, VmOutcome::LimitExceeded(LimitKind::HostCalls));
}

#[test]
fn b4_rc_refcell_cycle_hits_memory_limit() {
    let src = r#"
    use tine_std::prelude::*;
    use std::rc::Rc;
    use std::cell::RefCell;

    struct CycleNode {
        next: Option<Rc<RefCell<CycleNode>>>,
        payload: Vec<u8>,
    }

    pub async fn run(_cx: Cx) -> Result<()> {
        for _ in 0..10_000 {
            let a = Rc::new(RefCell::new(CycleNode {
                next: None,
                payload: vec![1, 2, 3, 4],
            }));
            let b = Rc::new(RefCell::new(CycleNode {
                next: Some(Rc::clone(&a)),
                payload: vec![5, 6, 7, 8],
            }));
            a.borrow_mut().next = Some(b);
            // `a` and `b` drop here, leaving strong == 1 cycle leaked on metered heap.
        }
        Ok(())
    }
    "#;
    let limits = VmLimits {
        max_memory_bytes: 32 * 1024,
        ..VmLimits::default()
    };
    let (out, _vm) = run_entry(src, limits, false);
    assert_eq!(
        out,
        VmOutcome::LimitExceeded(LimitKind::Memory),
        "expected LimitKind::Memory on Rc cycle leak"
    );
}

fn make_test_bc_fn(
    id: FnIdx,
    name: &str,
    param_tys: Vec<CheckedTy>,
    ret_ty: CheckedTy,
    reg_count: u16,
    code: Vec<Op>,
) -> BcFunction {
    let spans = vec![Span::dummy(); code.len()];
    BcFunction {
        id,
        name: name.to_string(),
        is_closure: false,
        is_async: false,
        param_count: param_tys.len() as u16,
        capture_count: 0,
        reg_count,
        param_tys,
        ret_ty,
        callees: Vec::new(),
        source_span: Span::dummy(),
        code,
        spans,
    }
}

fn make_test_module(functions: Vec<BcFunction>, bytes_pool: Vec<Vec<u8>>) -> BcModule {
    BcModule {
        format_version: FORMAT_VERSION,
        entry_fn: Some(0),
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        vtables: Vec::new(),
        functions,
        consts: Vec::new(),
        strings: Vec::new(),
        bytes_pool,
    }
}

fn run_raw_module(module: BcModule) -> (Value, Vm) {
    let mut vm = Vm::new_at_fn(module, 0, Vec::new(), false, VmLimits::default(), false)
        .expect("Vm::new_at_fn");
    match vm.run() {
        VmOutcome::Finished(val) => (val, vm),
        other => panic!("expected VmOutcome::Finished, got {other:?}"),
    }
}

fn extract_i32_vec(vm: &Vm, val: &Value) -> Vec<i32> {
    let Value::Heap(hid) = val else {
        panic!("expected Heap(Vec), got {val:?}");
    };
    let HeapObj::Vec(elems) = vm.heap.get(*hid).expect("heap get") else {
        panic!("expected HeapObj::Vec");
    };
    elems
        .iter()
        .map(|v| match v {
            Value::I32(n) => *n,
            other => panic!("expected Value::I32, got {other:?}"),
        })
        .collect()
}

/// Emits bytecode ops that allocate a `Box<[i32; 3]>` holding `vals` into `dst_box`.
fn emit_boxed_i32_array(
    ops: &mut Vec<Op>,
    tmp0: u16,
    tmp1: u16,
    tmp2: u16,
    tmp_arr: u16,
    dst_box: u16,
    vals: [i32; 3],
) {
    ops.push(Op::LoadInt {
        dst: tmp0,
        val: vals[0] as i128,
        ty: ScalarTy::I32,
    });
    ops.push(Op::LoadInt {
        dst: tmp1,
        val: vals[1] as i128,
        ty: ScalarTy::I32,
    });
    ops.push(Op::LoadInt {
        dst: tmp2,
        val: vals[2] as i128,
        ty: ScalarTy::I32,
    });
    ops.push(Op::MakeArray {
        dst: tmp_arr,
        elems: vec![tmp0, tmp1, tmp2],
    });
    ops.push(Op::BoxNew {
        dst: dst_box,
        val: tmp_arr,
    });
}

/// Emits a loop draining `iter_reg` into `out_vec_reg`, optionally dereferencing each item.
#[allow(clippy::too_many_arguments)]
fn emit_drain_iter(
    ops: &mut Vec<Op>,
    iter_reg: u16,
    out_vec_reg: u16,
    ref_vec_reg: u16,
    opt_reg: u16,
    cond_reg: u16,
    item_reg: u16,
    val_reg: u16,
    unit_reg: u16,
    deref_item: bool,
) {
    ops.push(Op::MakeVec {
        dst: out_vec_reg,
        elems: Vec::new(),
    });
    ops.push(Op::RefLocal {
        dst: ref_vec_reg,
        src: out_vec_reg,
        is_mut: true,
    });
    let loop_pc = ops.len() as u32;
    ops.push(Op::IterNext {
        dst_opt: opt_reg,
        iter: iter_reg,
    });
    ops.push(Op::TestBuiltinVariant {
        dst_bool: cond_reg,
        src: opt_reg,
        kind: BuiltinVariantKind::OptionSome,
    });
    let jump_idx = ops.len();
    ops.push(Op::JumpIfFalse {
        cond: cond_reg,
        target: 0,
    });
    ops.push(Op::GetBuiltinField {
        dst: item_reg,
        src: opt_reg,
        field_idx: 0,
        field_name: None,
    });
    let push_reg = if deref_item {
        ops.push(Op::DerefRead {
            dst: val_reg,
            ptr_reg: item_reg,
        });
        val_reg
    } else {
        item_reg
    };
    ops.push(Op::CallMethod {
        dst: unit_reg,
        receiver: ref_vec_reg,
        receiver_kind: MethodReceiverKind::RefMut,
        owner: "Vec".to_string(),
        method: "push".to_string(),
        type_args: Vec::new(),
        args: vec![push_reg],
    });
    ops.push(Op::Jump(loop_pc));
    let done_pc = ops.len() as u32;
    ops[jump_idx] = Op::JumpIfFalse {
        cond: cond_reg,
        target: done_pc,
    };
}

#[test]
fn box_array_source_and_flatten_iteration() {
    // 1. Direct helper checks on HeapObj::Box wrapping HeapObj::Array and StaticBytes
    let mut module = make_test_module(Vec::new(), vec![b"abc".to_vec()]);
    let mut heap = MeteredHeap::new(1024 * 1024);
    let arr_hid = heap
        .alloc(HeapObj::Array(vec![
            Value::I32(10),
            Value::I32(20),
            Value::I32(30),
        ]))
        .expect("alloc array");
    let box_hid = heap
        .alloc(HeapObj::Box(Value::Heap(arr_hid)))
        .expect("alloc box");
    let boxed_val = Value::Heap(box_hid);

    let rs = resolve_slice(&module, &heap, &NoLocals, &boxed_val).expect("resolve_slice");
    assert!(matches!(
        rs,
        ResolvedSlice::HeapArray {
            hid,
            start: 0,
            end: 3,
            is_mut: false
        } if hid == arr_hid
    ));

    let (into_iter_val, _) = make_source_iter(
        &module,
        &mut heap,
        &NoLocals,
        &IterKind::ArrayIntoIter,
        &boxed_val,
        None,
    )
    .expect("ArrayIntoIter on Box<[i32; 3]>");
    let Value::Heap(into_hid) = into_iter_val else {
        panic!("expected Heap iter");
    };
    assert!(matches!(
        heap.get(into_hid).expect("heap"),
        HeapObj::Iter(IterNode::VecIntoIter { items, front: 0, back: 3 })
            if items == &[Value::I32(10), Value::I32(20), Value::I32(30)]
    ));

    let (slice_iter_val, _) = make_source_iter(
        &module,
        &mut heap,
        &NoLocals,
        &IterKind::SliceIter,
        &boxed_val,
        None,
    )
    .expect("SliceIter on Box<[i32; 3]>");
    let Value::Heap(slice_hid) = slice_iter_val else {
        panic!("expected Heap iter");
    };
    assert!(matches!(
        heap.get(slice_hid).expect("heap"),
        HeapObj::Iter(IterNode::SliceIter {
            front: 0,
            back: 3,
            is_mut: false,
            ..
        })
    ));

    let boxed_static_hid = heap
        .alloc(HeapObj::Box(Value::Ref(Place::static_bytes(0))))
        .expect("alloc boxed static bytes");
    let (bytes_iter_val, _) = make_source_iter(
        &module,
        &mut heap,
        &NoLocals,
        &IterKind::ArrayIntoIter,
        &Value::Heap(boxed_static_hid),
        None,
    )
    .expect("ArrayIntoIter on Box<StaticBytes>");
    let Value::Heap(bytes_hid) = bytes_iter_val else {
        panic!("expected Heap iter");
    };
    assert!(matches!(
        heap.get(bytes_hid).expect("heap"),
        HeapObj::Iter(IterNode::VecIntoIter { items, front: 0, back: 3 })
            if items == &[Value::U8(b'a'), Value::U8(b'b'), Value::U8(b'c')]
    ));

    // 2. End-to-end VM bytecode: ArrayIntoIter on Box<[i32; 3]>
    let mut ops = Vec::new();
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 4, [10, 20, 30]);
    ops.push(Op::IterMake {
        dst: 5,
        src: 4,
        kind: IterKind::ArrayIntoIter,
        extra: None,
    });
    emit_drain_iter(&mut ops, 5, 6, 7, 8, 9, 10, 11, 12, false);
    ops.push(Op::Return(6));
    module.functions = vec![make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 13, ops)];
    let (val, vm) = run_raw_module(module.clone());
    assert_eq!(extract_i32_vec(&vm, &val), vec![10, 20, 30]);

    // 3. End-to-end VM bytecode: SliceIter on &Box<[i32; 3]>
    let mut ops = Vec::new();
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 4, [4, 5, 6]);
    ops.push(Op::RefLocal {
        dst: 5,
        src: 4,
        is_mut: false,
    });
    ops.push(Op::IterMake {
        dst: 6,
        src: 5,
        kind: IterKind::SliceIter,
        extra: None,
    });
    emit_drain_iter(&mut ops, 6, 7, 8, 9, 10, 11, 12, 13, true);
    ops.push(Op::Return(7));
    module.functions = vec![make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 14, ops)];
    let (val, vm) = run_raw_module(module.clone());
    assert_eq!(extract_i32_vec(&vm, &val), vec![4, 5, 6]);

    // 4. End-to-end VM bytecode: SliceIterMut on &mut Box<[i32; 3]> mutates elements in place
    let mut ops = Vec::new();
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 4, [10, 20, 30]);
    ops.push(Op::RefLocal {
        dst: 5,
        src: 4,
        is_mut: true,
    });
    ops.push(Op::IterMake {
        dst: 6,
        src: 5,
        kind: IterKind::SliceIterMut,
        extra: None,
    });
    ops.push(Op::LoadInt {
        dst: 7,
        val: 1,
        ty: ScalarTy::I32,
    });
    let loop_pc = ops.len() as u32;
    ops.push(Op::IterNext {
        dst_opt: 8,
        iter: 6,
    });
    ops.push(Op::TestBuiltinVariant {
        dst_bool: 9,
        src: 8,
        kind: BuiltinVariantKind::OptionSome,
    });
    let jmp_idx = ops.len();
    ops.push(Op::JumpIfFalse {
        cond: 9,
        target: 0,
    });
    ops.push(Op::GetBuiltinField {
        dst: 10,
        src: 8,
        field_idx: 0,
        field_name: None,
    });
    ops.push(Op::DerefRead {
        dst: 11,
        ptr_reg: 10,
    });
    ops.push(Op::Binary {
        dst: 12,
        op: BinOp::Add,
        lhs: 11,
        rhs: 7,
        ty: ScalarTy::I32,
    });
    ops.push(Op::DerefWrite {
        ptr_reg: 10,
        val: 12,
    });
    ops.push(Op::Jump(loop_pc));
    let after_mut_pc = ops.len() as u32;
    ops[jmp_idx] = Op::JumpIfFalse {
        cond: 9,
        target: after_mut_pc,
    };
    ops.push(Op::IterMake {
        dst: 13,
        src: 4,
        kind: IterKind::ArrayIntoIter,
        extra: None,
    });
    emit_drain_iter(&mut ops, 13, 14, 15, 16, 17, 18, 19, 20, false);
    ops.push(Op::Return(14));
    module.functions = vec![make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 21, ops)];
    let (val, vm) = run_raw_module(module.clone());
    assert_eq!(extract_i32_vec(&vm, &val), vec![11, 21, 31]);

    // 5. Flatten on Vec<Box<[i32; 3]>> (owned Box<[T; N]> via value_into_iter_hid)
    let mut ops = Vec::new();
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 4, [1, 2, 3]);
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 5, [4, 5, 6]);
    ops.push(Op::MakeVec {
        dst: 6,
        elems: vec![4, 5],
    });
    ops.push(Op::IterMake {
        dst: 7,
        src: 6,
        kind: IterKind::VecIntoIter,
        extra: None,
    });
    ops.push(Op::IterAdapt {
        dst: 8,
        iter: 7,
        kind: IterKind::Flatten,
        arg: None,
    });
    emit_drain_iter(&mut ops, 8, 9, 10, 11, 12, 13, 14, 15, false);
    ops.push(Op::Return(9));
    module.functions = vec![make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 16, ops)];
    let (val, vm) = run_raw_module(module.clone());
    assert_eq!(extract_i32_vec(&vm, &val), vec![1, 2, 3, 4, 5, 6]);

    // 6. Flatten on &Vec<Box<[i32; 3]>> (&Box<[T; N]> yields &T via SliceIter in value_into_iter_hid)
    let mut ops = Vec::new();
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 4, [1, 2, 3]);
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 5, [4, 5, 6]);
    ops.push(Op::MakeVec {
        dst: 6,
        elems: vec![4, 5],
    });
    ops.push(Op::RefLocal {
        dst: 7,
        src: 6,
        is_mut: false,
    });
    ops.push(Op::IterMake {
        dst: 8,
        src: 7,
        kind: IterKind::SliceIter,
        extra: None,
    });
    ops.push(Op::IterAdapt {
        dst: 9,
        iter: 8,
        kind: IterKind::Flatten,
        arg: None,
    });
    emit_drain_iter(&mut ops, 9, 10, 11, 12, 13, 14, 15, 16, true);
    ops.push(Op::Return(10));
    module.functions = vec![make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 17, ops)];
    let (val, vm) = run_raw_module(module.clone());
    assert_eq!(extract_i32_vec(&vm, &val), vec![1, 2, 3, 4, 5, 6]);

    // 7. Flatten on &mut Vec<Box<[i32; 3]>> (&mut Box<[T; N]> yields &mut T via SliceIterMut)
    let mut ops = Vec::new();
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 4, [1, 2, 3]);
    emit_boxed_i32_array(&mut ops, 0, 1, 2, 3, 5, [4, 5, 6]);
    ops.push(Op::MakeVec {
        dst: 6,
        elems: vec![4, 5],
    });
    ops.push(Op::RefLocal {
        dst: 7,
        src: 6,
        is_mut: true,
    });
    ops.push(Op::IterMake {
        dst: 8,
        src: 7,
        kind: IterKind::SliceIterMut,
        extra: None,
    });
    ops.push(Op::IterAdapt {
        dst: 9,
        iter: 8,
        kind: IterKind::Flatten,
        arg: None,
    });
    ops.push(Op::LoadInt {
        dst: 10,
        val: 100,
        ty: ScalarTy::I32,
    });
    let loop_pc = ops.len() as u32;
    ops.push(Op::IterNext {
        dst_opt: 11,
        iter: 9,
    });
    ops.push(Op::TestBuiltinVariant {
        dst_bool: 12,
        src: 11,
        kind: BuiltinVariantKind::OptionSome,
    });
    let jmp_idx = ops.len();
    ops.push(Op::JumpIfFalse {
        cond: 12,
        target: 0,
    });
    ops.push(Op::GetBuiltinField {
        dst: 13,
        src: 11,
        field_idx: 0,
        field_name: None,
    });
    ops.push(Op::DerefRead {
        dst: 14,
        ptr_reg: 13,
    });
    ops.push(Op::Binary {
        dst: 15,
        op: BinOp::Add,
        lhs: 14,
        rhs: 10,
        ty: ScalarTy::I32,
    });
    ops.push(Op::DerefWrite {
        ptr_reg: 13,
        val: 15,
    });
    ops.push(Op::Jump(loop_pc));
    let after_mut_pc = ops.len() as u32;
    ops[jmp_idx] = Op::JumpIfFalse {
        cond: 12,
        target: after_mut_pc,
    };
    ops.push(Op::IterMake {
        dst: 16,
        src: 6,
        kind: IterKind::VecIntoIter,
        extra: None,
    });
    ops.push(Op::IterAdapt {
        dst: 17,
        iter: 16,
        kind: IterKind::Flatten,
        arg: None,
    });
    emit_drain_iter(&mut ops, 17, 18, 19, 20, 21, 22, 23, 24, false);
    ops.push(Op::Return(18));
    module.functions = vec![make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 25, ops)];
    let (val, vm) = run_raw_module(module.clone());
    assert_eq!(extract_i32_vec(&vm, &val), vec![101, 102, 103, 104, 105, 106]);

    // 8. FlatMap returning Box<[i32; 2]> via Op::BoxNew
    let mut main_ops = vec![
        Op::LoadInt {
            dst: 0,
            val: 10,
            ty: ScalarTy::I32,
        },
        Op::LoadInt {
            dst: 1,
            val: 20,
            ty: ScalarTy::I32,
        },
        Op::MakeVec {
            dst: 2,
            elems: vec![0, 1],
        },
        Op::IterMake {
            dst: 3,
            src: 2,
            kind: IterKind::VecIntoIter,
            extra: None,
        },
        Op::MakeClosure {
            dst: 4,
            fn_idx: 1,
            captures: Vec::new(),
        },
        Op::IterAdapt {
            dst: 5,
            iter: 3,
            kind: IterKind::FlatMap,
            arg: Some(4),
        },
    ];
    emit_drain_iter(&mut main_ops, 5, 6, 7, 8, 9, 10, 11, 12, false);
    main_ops.push(Op::Return(6));

    let closure_ops = vec![
        Op::LoadInt {
            dst: 1,
            val: 1,
            ty: ScalarTy::I32,
        },
        Op::Binary {
            dst: 2,
            op: BinOp::Add,
            lhs: 0,
            rhs: 1,
            ty: ScalarTy::I32,
        },
        Op::MakeArray {
            dst: 3,
            elems: vec![0, 2],
        },
        Op::BoxNew { dst: 4, val: 3 },
        Op::Return(4),
    ];
    let mut closure_fn = make_test_bc_fn(
        1,
        "flat_map_box_array",
        vec![CheckedTy::I32],
        CheckedTy::Box(Box::new(CheckedTy::Array {
            elem: Box::new(CheckedTy::I32),
            len: 2,
        })),
        5,
        closure_ops,
    );
    closure_fn.is_closure = true;

    module.functions = vec![
        make_test_bc_fn(0, "main", vec![], CheckedTy::Unit, 13, main_ops),
        closure_fn,
    ];
    let (val, vm) = run_raw_module(module);
    assert_eq!(extract_i32_vec(&vm, &val), vec![10, 11, 20, 21]);

    // 9. Compiled Tine code: .iter().flatten() / .iter_mut().flatten() on Vec<[i64; 2]> and Vec<Vec<i64>>
    let (out, vm) = run_entry(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let arrs = vec![[1i64, 2], [3, 4]];
            let flat_arrs: Vec<i64> = arrs.iter().flatten().map(|x| *x).collect();
            assert_eq!(flat_arrs, vec![1i64, 2, 3, 4]);

            let mut vecs = vec![vec![10i64, 20], vec![30]];
            for x in vecs.iter_mut().flatten() {
                *x += 5;
            }
            assert_eq!(vecs, vec![vec![15i64, 25], vec![35]]);
            print!("ok");
            Ok(())
        }
        "#,
        VmLimits::default(),
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout, "ok");
}

#[test]
fn cap_profile_disabled_slots_and_arc_module_sharing() {
    // Compile-time guarantee that `Vm` is `Send` (thanks to `Arc<BcModule>`).
    fn assert_send<T: Send>() {}
    assert_send::<Vm>();

    let limits = VmLimits::default();
    let wot_caps = CapTable::new_with_profile(CapProfile::WOT, false, &limits);
    assert_eq!(wot_caps.entries.len(), 9);
    let CapEntry::Cx {
        repo,
        work,
        agents,
        judge,
        exec,
        transcript,
        clock,
        rand,
        vc,
    } = wot_caps.get(wot_caps.root_cx).expect("root_cx")
    else {
        panic!("expected CapEntry::Cx");
    };
    assert_eq!(*repo, CapId::DISABLED);
    assert_ne!(*work, CapId::DISABLED);
    assert_ne!(*agents, CapId::DISABLED);
    assert_ne!(*judge, CapId::DISABLED);
    assert_ne!(*exec, CapId::DISABLED);
    assert_ne!(*transcript, CapId::DISABLED);
    assert_ne!(*clock, CapId::DISABLED);
    assert_ne!(*rand, CapId::DISABLED);
    assert_ne!(*vc, CapId::DISABLED);

    let err = wot_caps
        .get_cx_field(wot_caps.root_cx, "repo")
        .expect_err("cx.repo must be disabled in WOT profile");
    assert!(
        matches!(&err, VmError::InvalidBytecode(msg) if msg.contains("cx.repo") && msg.contains("disabled")),
        "unexpected error: {err:?}"
    );
    assert!(wot_caps.get_cx_field(wot_caps.root_cx, "work").is_ok());
    assert!(wot_caps.get_cx_field(wot_caps.root_cx, "vc").is_ok());

    // Compile bytecode with `CheckOptions::all()` that accesses `cx.repo`, then run under
    // `CapProfile::WOT` vs `CapProfile::ALL` sharing a single `Arc<BcModule>`.
    let repo_src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let s = cx.repo.read_to_string("a.txt").await?;
        print!("{s}");
        Ok(())
    }
    "#;
    let shared_repo_mod = Arc::new(compile(repo_src));

    let mut vm_wot = Vm::new_with_profile(
        Arc::clone(&shared_repo_mod),
        CapProfile::WOT,
        false,
        VmLimits::default(),
    )
    .expect("Vm::new_with_profile WOT");
    let out_wot = vm_wot.run();
    assert!(
        matches!(
            &out_wot,
            VmOutcome::Error(VmError::InvalidBytecode(msg))
                if msg.contains("cx.repo") && msg.contains("disabled")
        ),
        "expected InvalidBytecode for disabled cx.repo, got {out_wot:?}"
    );

    let mut vm_all = Vm::new_with_profile(
        Arc::clone(&shared_repo_mod),
        CapProfile::ALL,
        false,
        VmLimits::default(),
    )
    .expect("Vm::new_with_profile ALL");
    assert!(matches!(
        vm_all.run(),
        VmOutcome::HostCall(ref req) if req.capability == "repo" && req.method == "read_to_string"
    ));
    let out_all = vm_all.resume(Ok(JsonValue::String("ok-repo".to_string())));
    assert_ok_unit(&vm_all, out_all);
    assert_eq!(vm_all.stdout, "ok-repo");
    assert_eq!(Arc::strong_count(&shared_repo_mod), 3);

    // PURE profile omits everything except clock & rand; share another `Arc<BcModule>` across two VMs.
    let pure_src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let t = cx.clock.now().await?;
        let r = cx.rand.u64().await?;
        print!("{t}:{r}");
        Ok(())
    }
    "#;
    let shared_pure = Arc::new(compile(pure_src));
    let mut vm_p1 = Vm::new_with_profile(
        Arc::clone(&shared_pure),
        CapProfile::PURE,
        false,
        VmLimits::default(),
    )
    .unwrap();
    let mut vm_p2 = Vm::new_with_profile(
        Arc::clone(&shared_pure),
        CapProfile::PURE,
        false,
        VmLimits::default(),
    )
    .unwrap();
    assert!(matches!(vm_p1.run(), VmOutcome::HostCall(ref r) if r.capability == "clock"));
    assert!(matches!(vm_p2.run(), VmOutcome::HostCall(ref r) if r.capability == "clock"));
    assert!(matches!(
        vm_p1.resume(Ok(JsonValue::Int(10))),
        VmOutcome::HostCall(ref r) if r.capability == "rand"
    ));
    assert!(matches!(
        vm_p2.resume(Ok(JsonValue::Int(20))),
        VmOutcome::HostCall(ref r) if r.capability == "rand"
    ));
    let out_p1 = vm_p1.resume(Ok(JsonValue::String("1".to_string())));
    let out_p2 = vm_p2.resume(Ok(JsonValue::String("2".to_string())));
    assert_ok_unit(&vm_p1, out_p1);
    assert_ok_unit(&vm_p2, out_p2);
    assert_eq!(vm_p1.stdout, "10:1");
    assert_eq!(vm_p2.stdout, "20:2");
}

#[test]
fn binary_vc_payload_commit_and_large_read_roundtrip() {
    let vc_src = r#"
    use tine_std::prelude::*;
    pub async fn run(cx: Cx) -> Result<()> {
        let repo = cx.vc.repo("acme/app").await?;
        let tree = repo.at("main@tip").await?;
        let bytes = tree.read("big.bin").await?;
        let req = CommitReq {
            base_rev: String::from("rev:0"),
            change_id: String::from("chg-1"),
            expected_change_rev: String::from("rev:0"),
            edits: vec![
                VcEdit {
                    path: String::from("a.txt"),
                    content: Some(b"hello-world".to_vec()),
                },
                VcEdit {
                    path: String::from("del.txt"),
                    content: None,
                },
                VcEdit {
                    path: String::from("bin.dat"),
                    content: Some(vec![0u8, 1, 2, 255, 128]),
                },
                VcEdit {
                    path: String::from("empty.dat"),
                    content: Some(Vec::new()),
                },
            ],
            description: String::from("binary payload commit"),
        };
        let rev = tree.commit(req).await?;

        // Also exercise JoinCapReply path with `join_all` calling `tree.read`.
        let joined = join_all(vec![tree.read("joined.bin")]).await;
        let joined_bytes = joined[0].clone()?;
        print!("{}|{}|{}|{}|{}", bytes.len(), bytes[0], bytes[65572], rev.rev_id, joined_bytes.len());
        Ok(())
    }
    "#;

    let module = Arc::new(compile(vc_src));

    // 1. Binary VC payload enabled
    let mut vm = Vm::new_with_profile(
        Arc::clone(&module),
        CapProfile::WOT,
        false,
        VmLimits::default(),
    )
    .expect("Vm::new_with_profile");
    vm.set_binary_vc_payload(true);

    // Step 1: vc.repo("acme/app")
    match vm.run() {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "vc");
            assert_eq!(req.method, "repo");
            assert!(req.payload.is_empty());
        }
        other => panic!("expected vc.repo, got {other:?}"),
    }

    // Step 2: vc.at("main@tip")
    let repo_reply = JsonValue::Object(BTreeMap::from([(
        "writable".to_string(),
        JsonValue::Bool(true),
    )]));
    match vm.resume_with_payload(Ok(repo_reply), None) {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "vc");
            assert_eq!(req.method, "at");
            assert!(req.payload.is_empty());
        }
        other => panic!("expected vc.at, got {other:?}"),
    }

    // Step 3: vc.read("big.bin") -> supply 65,573 raw bytes (> 64 KiB) via payload!
    let at_reply = JsonValue::Object(BTreeMap::from([
        ("rev".to_string(), JsonValue::String("rev:10".to_string())),
        ("writable".to_string(), JsonValue::Bool(true)),
    ]));
    match vm.resume_with_payload(Ok(at_reply), None) {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "vc");
            assert_eq!(req.method, "read");
            assert_eq!(req.args["path"], JsonValue::String("big.bin".to_string()));
        }
        other => panic!("expected vc.read big.bin, got {other:?}"),
    }

    let large_payload: Vec<u8> = (0..65_573usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
    let expected_first = large_payload[0];
    let expected_last = large_payload[65_572];

    // Step 4: vc.commit -> verify raw binary payload and content_offset/content_len schema!
    let commit_req = match vm.resume_with_payload(Ok(JsonValue::Null), Some(large_payload)) {
        VmOutcome::HostCall(req) => req,
        other => panic!("expected vc.commit, got {other:?}"),
    };
    assert_eq!(commit_req.capability, "vc");
    assert_eq!(commit_req.method, "commit");
    let mut expected_commit_payload = Vec::new();
    expected_commit_payload.extend_from_slice(b"hello-world");
    expected_commit_payload.extend_from_slice(&[0u8, 1, 2, 255, 128]);
    assert_eq!(commit_req.payload, expected_commit_payload);

    let edits = commit_req.args["edits"].as_array().expect("edits array");
    assert_eq!(edits.len(), 4);
    assert_eq!(edits[0]["path"], JsonValue::String("a.txt".to_string()));
    assert_eq!(edits[0]["content_offset"], JsonValue::Int(0));
    assert_eq!(edits[0]["content_len"], JsonValue::Int(11));
    assert!(edits[0].as_object().unwrap().get("content").is_none());

    assert_eq!(edits[1]["path"], JsonValue::String("del.txt".to_string()));
    assert_eq!(edits[1]["content"], JsonValue::Null);
    assert!(edits[1].as_object().unwrap().get("content_offset").is_none());

    assert_eq!(edits[2]["path"], JsonValue::String("bin.dat".to_string()));
    assert_eq!(edits[2]["content_offset"], JsonValue::Int(11));
    assert_eq!(edits[2]["content_len"], JsonValue::Int(5));

    assert_eq!(edits[3]["path"], JsonValue::String("empty.dat".to_string()));
    assert_eq!(edits[3]["content_offset"], JsonValue::Int(16));
    assert_eq!(edits[3]["content_len"], JsonValue::Int(0));

    let commit_reply = JsonValue::Object(BTreeMap::from([
        ("change_id".to_string(), JsonValue::String("chg-1".to_string())),
        ("rev_id".to_string(), JsonValue::String("rev:11".to_string())),
    ]));

    // Step 5: JoinCapReply vc.read("joined.bin") with binary payload
    match vm.resume_with_payload(Ok(commit_reply), None) {
        VmOutcome::HostCall(req) => {
            assert_eq!(req.capability, "vc");
            assert_eq!(req.method, "read");
            assert_eq!(req.args["path"], JsonValue::String("joined.bin".to_string()));
        }
        other => panic!("expected joined vc.read, got {other:?}"),
    }
    let out = vm.resume_with_payload(Ok(JsonValue::Null), Some(vec![42u8; 256]));
    assert_ok_unit(&vm, out);
    assert_eq!(
        vm.stdout,
        format!("65573|{expected_first}|{expected_last}|rev:11|256")
    );

    // 2. When binary_vc_payload is false (default), vc.commit still uses JSON byte arrays and empty payload.
    let mut vm_json = Vm::new_with_profile(
        Arc::clone(&module),
        CapProfile::WOT,
        false,
        VmLimits::default(),
    )
    .unwrap();
    assert!(matches!(vm_json.run(), VmOutcome::HostCall(_)));
    assert!(matches!(
        vm_json.resume(Ok(JsonValue::Object(BTreeMap::from([(
            "writable".to_string(),
            JsonValue::Bool(true)
        )])))),
        VmOutcome::HostCall(_)
    ));
    assert!(matches!(
        vm_json.resume(Ok(JsonValue::Object(BTreeMap::from([
            ("rev".to_string(), JsonValue::String("rev:10".to_string())),
            ("writable".to_string(), JsonValue::Bool(true)),
        ])))),
        VmOutcome::HostCall(_)
    ));
    let json_commit_req = match vm_json.resume(Ok(JsonValue::Array(vec![JsonValue::Int(9)]))) {
        VmOutcome::HostCall(req) => req,
        other => panic!("expected vc.commit, got {other:?}"),
    };
    assert!(json_commit_req.payload.is_empty());
    let json_edits = json_commit_req.args["edits"].as_array().unwrap();
    assert!(json_edits[0]["content"].as_array().is_some());
    assert!(json_edits[0].as_object().unwrap().get("content_offset").is_none());

    // 3. Oversized payload on vc.read triggers LimitKind::Memory before allocating Vec<Value>
    let mut vm_oom = Vm::new_with_profile(
        Arc::clone(&module),
        CapProfile::WOT,
        false,
        VmLimits {
            max_memory_bytes: 16 * 1024,
            ..VmLimits::default()
        },
    )
    .unwrap();
    vm_oom.set_binary_vc_payload(true);
    assert!(matches!(vm_oom.run(), VmOutcome::HostCall(_)));
    assert!(matches!(
        vm_oom.resume(Ok(JsonValue::Object(BTreeMap::from([(
            "writable".to_string(),
            JsonValue::Bool(true)
        )])))),
        VmOutcome::HostCall(_)
    ));
    assert!(matches!(
        vm_oom.resume(Ok(JsonValue::Object(BTreeMap::from([
            ("rev".to_string(), JsonValue::String("rev:10".to_string())),
            ("writable".to_string(), JsonValue::Bool(true)),
        ])))),
        VmOutcome::HostCall(_)
    ));
    let oom_out = vm_oom.resume_with_payload(Ok(JsonValue::Null), Some(vec![1u8; 65_536]));
    assert_eq!(oom_out, VmOutcome::LimitExceeded(LimitKind::Memory));

    // 4. Error reply ignores payload and yields guest Result::Err
    let mut vm_err = Vm::new_with_profile(
        module,
        CapProfile::WOT,
        false,
        VmLimits::default(),
    )
    .unwrap();
    assert!(matches!(vm_err.run(), VmOutcome::HostCall(_)));
    assert!(matches!(
        vm_err.resume(Ok(JsonValue::Object(BTreeMap::from([(
            "writable".to_string(),
            JsonValue::Bool(true)
        )])))),
        VmOutcome::HostCall(_)
    ));
    assert!(matches!(
        vm_err.resume(Ok(JsonValue::Object(BTreeMap::from([
            ("rev".to_string(), JsonValue::String("rev:10".to_string())),
            ("writable".to_string(), JsonValue::Bool(true)),
        ])))),
        VmOutcome::HostCall(_)
    ));
    let err_out = vm_err.resume_with_payload(
        Err(TineError::NotFound("missing big.bin".into())),
        Some(vec![1, 2, 3]),
    );
    match err_out {
        VmOutcome::Finished(Value::Heap(hid)) => {
            assert!(matches!(vm_err.heap.get(hid).unwrap(), HeapObj::Result(Err(_))));
        }
        other => panic!("expected Finished(Err(...)), got {other:?}"),
    }
}

#[test]
fn preemption_cancel_flag_stops_infinite_loop_before_fuel_limit() {
    let module = Arc::new(compile(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx; loop {} }",
    ));

    // 1. Pre-cancelled flag stops immediately at start of `run_inner()` with 0 fuel used.
    let pre_flag = Arc::new(AtomicBool::new(true));
    let mut vm_pre = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    vm_pre.set_cancel_flag(Some(Arc::clone(&pre_flag)));
    assert_eq!(vm_pre.run(), VmOutcome::Cancelled);
    assert!(vm_pre.finished);
    assert_eq!(vm_pre.fuel_used, 0);
    assert_eq!(vm_pre.run(), VmOutcome::Error(VmError::AlreadyFinished));

    // 2. Background thread flips cancel flag while `loop {}` is executing.
    let flag = Arc::new(AtomicBool::new(false));
    let flag_setter = Arc::clone(&flag);
    let max_fuel = 100_000_000;
    let mut vm = Vm::new(
        module,
        false,
        VmLimits {
            max_fuel,
            ..VmLimits::default()
        },
    )
    .unwrap();
    vm.set_cancel_flag(Some(flag));

    let handle = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(20));
        flag_setter.store(true, Ordering::Relaxed);
    });

    let out = vm.run();
    handle.join().unwrap();
    assert_eq!(out, VmOutcome::Cancelled);
    assert!(vm.finished);
    assert!(
        vm.fuel_used < max_fuel,
        "expected cancellation well before max_fuel ({} < {})",
        vm.fuel_used,
        max_fuel
    );
}

#[test]
fn preemption_deadline_stops_infinite_loop_near_deadline() {
    let module = Arc::new(compile(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx; loop {} }",
    ));

    // 1. Already-expired deadline stops immediately at start of `run_inner()`.
    let mut vm_past = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    vm_past.set_deadline(Some(Instant::now() - Duration::from_millis(1)));
    assert_eq!(vm_past.run(), VmOutcome::LimitExceeded(LimitKind::Time));
    assert!(vm_past.finished);
    assert_eq!(vm_past.fuel_used, 0);

    // 2. Future deadline (40 ms) stops infinite loop cleanly near configured deadline.
    let max_fuel = 100_000_000;
    let mut vm = Vm::new(
        module,
        false,
        VmLimits {
            max_fuel,
            ..VmLimits::default()
        },
    )
    .unwrap();
    let start = Instant::now();
    vm.set_deadline(Some(start + Duration::from_millis(40)));
    let out = vm.run();
    let elapsed = start.elapsed();

    assert_eq!(out, VmOutcome::LimitExceeded(LimitKind::Time));
    assert!(vm.finished);
    assert!(
        vm.fuel_used < max_fuel,
        "expected deadline preemption well before max_fuel ({} < {})",
        vm.fuel_used,
        max_fuel
    );
    assert!(
        elapsed >= Duration::from_millis(35) && elapsed < Duration::from_secs(2),
        "expected elapsed near 40ms deadline, got {elapsed:?}"
    );
}

#[test]
fn v1_non_allocating_loops_10m_range_fib_and_1m_format() {
    // 1. `for i in 0..10_000_000u64` finishes under default limits with zero per-iter heap growth.
    let src_10m = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut sum = 0u64;
            for i in 0..10_000_000u64 {
                sum += i;
            }
            println!("{sum}");
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src_10m, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout.trim(), "49999995000000");
    assert!(
        vm.heap.peak_bytes <= 128,
        "expected flat memory on 10M integer range loop, got peak_bytes={}",
        vm.heap.peak_bytes
    );
    assert_eq!(vm.gc_stats().0, 0);

    // 2. Boundary cases for integer Range and RangeInclusive (`0u8..=u8::MAX`, signed, start > end, break/continue).
    let src_bounds = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut u8_sum = 0u64;
            for x in 0u8..=u8::MAX {
                u8_sum += x as u64;
            }
            let mut i8_cnt = 0i32;
            for _ in i8::MIN..=i8::MAX {
                i8_cnt += 1;
            }
            let mut empty_cnt = 0i32;
            for _ in 10u8..=5u8 {
                empty_cnt += 1;
            }
            for _ in 10i32..5i32 {
                empty_cnt += 1;
            }
            let mut single_max = 0u64;
            for x in u8::MAX..=u8::MAX {
                single_max += x as u64;
            }
            let mut bc_sum = 0u8;
            for x in 250u8..=255u8 {
                if x == 252 {
                    continue;
                }
                if x == 255 {
                    break;
                }
                bc_sum += 1;
            }
            println!("{u8_sum},{i8_cnt},{empty_cnt},{single_max},{bc_sum}");
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src_bounds, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout.trim(), "32640,256,0,255,4");
    assert!(vm.heap.peak_bytes <= 256);

    // 3. 200,000 x fib calls finish well under default limits with flat memory.
    let src_fib = r#"
        use tine_std::prelude::*;
        fn fib(n: u64) -> u64 {
            let mut a = 0u64;
            let mut b = 1u64;
            for _ in 0..n {
                let next = a + b;
                a = b;
                b = next;
            }
            a
        }
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut acc = 0u64;
            for i in 0..200_000u64 {
                acc += fib(i % 12);
            }
            println!("{acc}");
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src_fib, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert!(
        vm.heap.peak_bytes <= 256,
        "expected flat memory on 200k fib, got peak_bytes={}",
        vm.heap.peak_bytes
    );

    // 4. 1,000,000 x format!("{k}") completes comfortably under default 64 MiB limit via GC.
    let src_fmt = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut total_bytes = 0usize;
            for k in 0..1_000_000u64 {
                let s = format!("{k}");
                total_bytes += s.len();
            }
            println!("{total_bytes}");
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src_fmt, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout.trim(), "5888890");
    assert!(
        vm.heap.peak_bytes < 512 * 1024,
        "expected < 512 KiB peak on 1M format!, got {} bytes",
        vm.heap.peak_bytes
    );
    assert!(vm.gc_stats().0 > 0, "expected watermark GC to have run");
}

#[test]
fn v1_ownership_hygiene_move_drop_return_and_container_shrink() {
    let src = r#"
        use tine_std::prelude::*;
        use std::rc::{Rc, Weak};
        use std::cell::RefCell;
        use std::collections::{BTreeMap, BTreeSet};

        fn consume_and_return(r: Rc<RefCell<i32>>) -> i32 {
            let _inner = r;
            99
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;

            // 1. Move, overwrite, and Return local clearing drop Rc accurately.
            let master = Rc::new(RefCell::new(10));
            let w: Weak<RefCell<i32>> = Rc::downgrade(&master);
            assert_eq!(Rc::strong_count(&master), 1);
            let moved = Rc::clone(&master);
            assert_eq!(Rc::strong_count(&master), 2);
            assert_eq!(consume_and_return(moved), 99);
            assert_eq!(Rc::strong_count(&master), 1);

            // 2. Match guard defer_clears keeps scrutinee valid across failed guard.
            let opt = Some(Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 2);
            let picked = match opt {
                Some(x) if *x.borrow() == 999 => Rc::strong_count(&x),
                Some(x) => Rc::strong_count(&x),
                None => 0,
            };
            assert_eq!(picked, 2);
            assert_eq!(Rc::strong_count(&master), 1);

            // 3. Container shrink drops: Vec pop/clear/truncate/dedup/resize
            let mut v = vec![Rc::clone(&master), Rc::clone(&master), Rc::clone(&master)];
            assert_eq!(Rc::strong_count(&master), 4);
            v.dedup();
            assert_eq!(v.len(), 1);
            assert_eq!(Rc::strong_count(&master), 2);
            v.resize(3, Rc::clone(&master));
            // resize creates 2 clones + args[1] temp dropped at stmt end => 1 + 1 + 2 = 4
            assert_eq!(Rc::strong_count(&master), 4);
            v.resize(1, Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 2);
            v.push(Rc::clone(&master));
            v.truncate(1);
            assert_eq!(Rc::strong_count(&master), 2);
            let popped = v.pop();
            assert_eq!(Rc::strong_count(&master), 2);
            drop(popped);
            assert_eq!(Rc::strong_count(&master), 1);
            v.push(Rc::clone(&master));
            v.clear();
            assert_eq!(Rc::strong_count(&master), 1);

            // 4. BTreeMap / HashMap remove, clear, and overwriting insert (dropping old key)
            let mut bm: BTreeMap<String, Rc<RefCell<i32>>> = BTreeMap::new();
            bm.insert("k".to_string(), Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 2);
            let old = bm.insert("k".to_string(), Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 3);
            drop(old);
            assert_eq!(Rc::strong_count(&master), 2);
            let removed = bm.remove("k");
            drop(removed);
            assert_eq!(Rc::strong_count(&master), 1);
            bm.insert("a".to_string(), Rc::clone(&master));
            bm.clear();
            assert_eq!(Rc::strong_count(&master), 1);

            let mut hm: HashMap<String, Rc<RefCell<i32>>> = HashMap::new();
            hm.insert("k".to_string(), Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 2);
            let _ = hm.remove("k");
            assert_eq!(Rc::strong_count(&master), 1);
            hm.insert("k2".to_string(), Rc::clone(&master));
            hm.clear();
            assert_eq!(Rc::strong_count(&master), 1);

            // 5. BTreeSet / HashSet remove, clear, and duplicate insert
            let mut bs: BTreeSet<String> = BTreeSet::new();
            assert!(bs.insert("alpha".to_string()));
            assert!(!bs.insert("alpha".to_string()));
            assert!(bs.remove("alpha"));
            assert!(bs.insert("beta".to_string()));
            bs.clear();

            let mut hs: HashSet<String> = HashSet::new();
            assert!(hs.insert("alpha".to_string()));
            assert!(!hs.insert("alpha".to_string()));
            assert!(hs.remove("alpha"));
            hs.clear();

            drop(master);
            assert!(w.upgrade().is_none());
            println!("hygiene ok");
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert_eq!(vm.stdout.trim(), "hygiene ok");
}

#[test]
fn v1_snapshot_compaction_pre_and_post_gc_roundtrip() {
    // Program allocates garbage > 64 KiB to trigger GC (creating non-empty `free_list`),
    // retains rich live heap state (Rc/Weak dead shell, RefGuard, iterators, maps/sets,
    // JsonValue, TineError, Closure), suspends on host calls both before and after GC,
    // and verifies VmSnapshotData compaction & identical execution after restore.
    let src = r#"
        use tine_std::prelude::*;
        use std::rc::{Rc, Weak};
        use std::cell::RefCell;
        use std::collections::{BTreeMap, BTreeSet};

        pub async fn run(cx: Cx) -> Result<()> {
            // Phase 1: Suspend pre-GC
            let t0 = cx.clock.now().await?;

            // Create live state spanning all root/edge types + dead Weak shell + active RefGuard
            let dead_rc = Rc::new(RefCell::new(777i32));
            let dead_weak: Weak<RefCell<i32>> = Rc::downgrade(&dead_rc);
            drop(dead_rc);

            let live_cell = Rc::new(RefCell::new(10i32));
            let guard = live_cell.borrow();
            assert_eq!(*guard, 10);

            let mut hm: HashMap<String, i32> = HashMap::new();
            hm.insert("x".to_string(), 1);
            let mut bm: BTreeMap<String, i32> = BTreeMap::new();
            bm.insert("y".to_string(), 2);
            let mut hs: HashSet<String> = HashSet::new();
            hs.insert("s1".to_string());
            let mut bs: BTreeSet<String> = BTreeSet::new();
            bs.insert("s2".to_string());
            let jv = JsonValue::Int(hm.len() as i64);
            let err_val = TineError::InvalidInput("keep me".to_string());
            let bonus = 5i32;
            let cl = |v: i32| v + bonus;

            let mut it = vec![10i32, 20, 30, 40]
                .into_iter()
                .filter(|n| *n >= 20)
                .map(|n| cl(n));
            let first_item = it.next().unwrap();

            // Churn > 128 KiB of garbage so GC runs and leaves a non-empty free_list.
            for k in 0..3500u64 {
                let _s = format!("garbage-payload-entry-number-{k}-padded-text");
            }

            // Phase 2: Suspend post-GC with live objects across free_list holes!
            let t1 = cx.clock.now().await?;

            assert!(dead_weak.upgrade().is_none());
            drop(guard);
            *live_cell.borrow_mut() += 5;
            let rest: Vec<i32> = it.collect();
            println!(
                "{t0},{t1},{},{first_item},{rest:?},{},{},{},{},{:?},{}",
                *live_cell.borrow(),
                hm["x"],
                bm["y"],
                hs.contains("s1"),
                bs.contains("s2"),
                jv,
                err_val
            );
            Ok(())
        }
    "#;
    let module = Arc::new(compile(src));

    // Reference un-snapshotted run.
    let mut vm_ref = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let VmOutcome::HostCall(req0) = vm_ref.run() else {
        panic!("expected clock.now #1");
    };
    assert_eq!(req0.method, "now");

    // Pre-GC snapshot round-trip: free_list should still be empty here.
    assert_eq!(vm_ref.gc_stats().1, 0);
    let pre_snap = VmSnapshotData::from_vm(&vm_ref);
    assert_eq!(pre_snap.heap.slots.len(), vm_ref.heap.slots.len());
    let mut vm_from_pre = pre_snap.into_vm(Arc::clone(&module)).unwrap();

    assert!(matches!(
        vm_ref.resume(Ok(JsonValue::Int(100))),
        VmOutcome::HostCall(_)
    ));
    assert!(matches!(
        vm_from_pre.resume(Ok(JsonValue::Int(100))),
        VmOutcome::HostCall(_)
    ));

    // Post-GC: GC must have run AND left free_list slots in vm_ref!
    let (cycles_before, free_len_before) = vm_ref.gc_stats();
    assert!(cycles_before >= 1, "expected GC to have run post-churn");
    assert!(
        free_len_before > 0,
        "expected non-empty free_list post-GC before snapshot"
    );

    // VmSnapshotData::from_vm MUST compact without running a new GC cycle!
    let post_snap = VmSnapshotData::from_vm(&vm_ref);
    assert_eq!(
        vm_ref.gc_stats(),
        (cycles_before, free_len_before),
        "from_vm must not trigger a new GC cycle or mutate source VM"
    );
    assert!(
        post_snap.heap.slots.len() < vm_ref.heap.slots.len(),
        "expected compacted snapshot ({}) < uncompacted heap ({})",
        post_snap.heap.slots.len(),
        vm_ref.heap.slots.len()
    );
    let recomputed_used: u64 = post_snap.heap.slots.iter().map(|s| s.byte_cost).sum();
    assert_eq!(post_snap.heap.used_bytes, recomputed_used);
    for (idx, slot) in post_snap.heap.slots.iter().enumerate() {
        assert_eq!(
            slot.byte_cost,
            slot.obj.estimated_bytes(),
            "slot {idx} byte_cost mismatch after compaction"
        );
    }

    // Restore from post-GC compacted snapshot and complete execution, comparing parity!
    let mut vm_from_post = post_snap.into_vm(Arc::clone(&module)).unwrap();
    let ref_out = vm_ref.resume(Ok(JsonValue::Int(200)));
    let post_out = vm_from_post.resume(Ok(JsonValue::Int(200)));
    assert_ok_unit(&vm_ref, ref_out);
    assert_ok_unit(&vm_from_post, post_out);
    assert_eq!(vm_from_post.stdout, vm_ref.stdout);
    assert!(vm_ref.stdout.contains("100,200,15,25,[35, 45],1,2,true,true,Int(1),"));
}

#[test]
fn v1_near_full_heap_churn_dos_terminates_quickly() {
    // Hold ~98% of a 1 MiB heap live in `Vec<String>` and spin allocating temporary garbage
    // to verify GC backoff + GC fuel quickly stops O(N^2) thrashing.
    let src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut keep: Vec<String> = Vec::new();
            let chunk = "X".repeat(1000);
            for _ in 0..970 {
                keep.push(chunk.clone());
            }
            let mut i = 0u64;
            loop {
                let s = format!("churn_{i}");
                if s.is_empty() { break; }
                i += 1;
            }
            println!("{}", keep.len());
            Ok(())
        }
    "#;
    let limits = VmLimits {
        max_memory_bytes: 1024 * 1024,
        max_fuel: 20_000_000,
        ..VmLimits::default()
    };
    let start = Instant::now();
    let (out, vm) = run_entry(src, limits, false);
    let elapsed = start.elapsed();
    assert!(
        matches!(
            out,
            VmOutcome::LimitExceeded(LimitKind::Fuel | LimitKind::Memory)
        ),
        "expected Fuel or Memory limit on 98%-full heap churn, got {out:?} (peak={} used={})",
        vm.heap.peak_bytes,
        vm.heap.used_bytes
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "expected near-full heap churn DoS test to stop rapidly, took {elapsed:?}"
    );
}

#[test]
fn p13_strict_reply_decoding_bad_reply_vs_guest_error() {
    let check_bad = |src: &str, bad_reply: JsonValue, payload: Option<Vec<u8>>| {
        let module = compile(src);
        let mut vm = Vm::new(module, false, VmLimits::default()).unwrap();
        assert!(matches!(vm.run(), VmOutcome::HostCall(_)));
        let out = vm.resume_with_payload(Ok(bad_reply), payload);
        assert!(
            matches!(out, VmOutcome::Error(VmError::BadReply(_))),
            "expected VmError::BadReply, got {out:?}"
        );
    };

    // Malformed `clock.now` (string instead of u64) -> VmError::BadReply (not catchable Result::Err)
    check_bad(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.clock.now().await; Ok(()) }",
        JsonValue::String("not-a-u64".into()),
        None,
    );

    // Malformed `dir.glob` (non-string array item) -> VmError::BadReply
    check_bad(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.repo.glob(\"*.rs\").await; Ok(()) }",
        JsonValue::Array(vec![JsonValue::Int(123)]),
        None,
    );

    // Non-`vc.read` with unexpected non-empty raw payload -> VmError::BadReply
    check_bad(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.clock.now().await; Ok(()) }",
        JsonValue::Int(123),
        Some(vec![1, 2, 3]),
    );

    // `rand.range` out of bounds [10, 20) -> VmError::BadReply
    check_bad(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.rand.range(10, 20).await; Ok(()) }",
        JsonValue::Int(25),
        None,
    );

    // `agents.join_all` mismatched length -> VmError::BadReply
    let join_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let h = cx.agents.spawn(Task::new("work")).await?;
            let _ = join_all(vec![h]).await;
            Ok(())
        }
    "#;
    let mut join_vm = Vm::new(compile(join_src), false, VmLimits::default()).unwrap();
    assert!(matches!(join_vm.run(), VmOutcome::HostCall(_)));
    let mut spawn_obj = BTreeMap::new();
    spawn_obj.insert("id".into(), JsonValue::String("a1".into()));
    assert!(matches!(
        join_vm.resume(Ok(JsonValue::Object(spawn_obj))),
        VmOutcome::HostCall(_)
    ));
    let out_join = join_vm.resume(Ok(JsonValue::Array(vec![])));
    assert!(
        matches!(out_join, VmOutcome::Error(VmError::BadReply(_))),
        "expected BadReply for wrong join_all array length, got {out_join:?}"
    );

    // `vc.read` with inline bytes when payload ref was expected, OR `bytes_in_payload: true` without payload -> BadReply
    let vc_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let repo = cx.vc.repo("demo").await?;
            let tree = repo.at("main@tip").await?;
            let _ = tree.read("a.txt").await;
            Ok(())
        }
    "#;
    let vc_mod = Arc::new(compile(vc_src));
    let mut vc_vm = Vm::new(Arc::clone(&vc_mod), false, VmLimits::default()).unwrap();
    assert!(matches!(vc_vm.run(), VmOutcome::HostCall(_)));
    let mut repo_obj = BTreeMap::new();
    repo_obj.insert("repo".into(), JsonValue::String("demo".into()));
    repo_obj.insert("writable".into(), JsonValue::Bool(true));
    assert!(matches!(
        vc_vm.resume(Ok(JsonValue::Object(repo_obj))),
        VmOutcome::HostCall(_)
    ));
    let mut at_obj = BTreeMap::new();
    at_obj.insert("rev".into(), JsonValue::String("main@tip".into()));
    at_obj.insert("writable".into(), JsonValue::Bool(true));
    assert!(matches!(
        vc_vm.resume(Ok(JsonValue::Object(at_obj.clone()))),
        VmOutcome::HostCall(_)
    ));
    let mut bip_only = BTreeMap::new();
    bip_only.insert("bytes_in_payload".into(), JsonValue::Bool(true));
    let out_no_payload = vc_vm.resume_with_payload(Ok(JsonValue::Object(bip_only)), None);
    assert!(matches!(
        out_no_payload,
        VmOutcome::Error(VmError::BadReply(_))
    ));

    // Legitimate guest `HostBackend` error continues yielding catchable `Result::Err(TineError)`.
    let catch_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let err = cx.repo.read_to_string("missing.txt").await.err().unwrap();
            println!("{err}");
            Ok(())
        }
    "#;
    let mut vm_err = Vm::new(compile(catch_src), false, VmLimits::default()).unwrap();
    assert!(matches!(vm_err.run(), VmOutcome::HostCall(_)));
    let out_err = vm_err.resume(Err(TineError::NotFound("no such file".into())));
    assert_ok_unit(&vm_err, out_err);
    assert!(vm_err.stdout.contains("no such file"));
}

#[test]
fn v5_limit_kind_informative_error_messages() {
    let mut per_cap = BTreeMap::new();
    per_cap.insert("repo".to_string(), 7u64);
    let limits = VmLimits {
        max_fuel: 10_000_000,
        max_memory_bytes: 67_108_864,
        max_recursion_depth: 1024,
        max_output_bytes: 1_048_576,
        default_max_host_calls: 10_000,
        max_host_calls_per_cap: per_cap,
    };

    assert_eq!(
        limits.format_limit_exceeded(LimitKind::Fuel),
        "fuel limit exceeded (max 10000000)"
    );
    assert_eq!(
        limits.format_limit_exceeded(LimitKind::Memory),
        "memory limit exceeded (max 67108864 bytes)"
    );
    assert_eq!(
        limits.format_limit_exceeded(LimitKind::RecursionDepth),
        "recursion depth limit exceeded (max 1024)"
    );
    assert_eq!(
        limits.format_limit_exceeded(LimitKind::Output),
        "output limit exceeded (max 1048576 bytes)"
    );
    assert_eq!(
        limits.format_limit_exceeded(LimitKind::HostCalls),
        "host call limit exceeded (max 10000)"
    );
    assert_eq!(
        limits.format_limit_exceeded_with_wall_ms(LimitKind::Time, Some(1500)),
        "wall time limit exceeded (max 1500 ms)"
    );

    let module = compile(
        "use tine_std::prelude::*;\npub async fn run(cx: Cx) -> Result<()> { let _ = cx.repo.exists(\"a\").await; Ok(()) }",
    );
    let mut vm = Vm::new(module, false, limits).unwrap();
    vm.set_wall_time_limit_ms(Some(250));
    assert_eq!(
        vm.format_limit_error(LimitKind::Time),
        "wall time limit exceeded (max 250 ms)"
    );
    assert_eq!(
        LimitKind::HostCalls.format_with_details(&vm.limits, Some("repo"), None),
        "host call limit exceeded for `repo` (max 7)"
    );
}

#[test]
fn phase2a_bug1_dyn_trait_drop_decrements_rc_and_gc_does_not_leak() {
    let src = r#"
use tine_std::prelude::*;
use std::rc::Rc;
use std::cell::RefCell;

trait Step {
    fn step(&self);
}

struct Holder {
    counter: Rc<RefCell<i32>>,
}

impl Step for Holder {
    fn step(&self) {
        *self.counter.borrow_mut() += 1;
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let c = Rc::new(RefCell::new(0i32));
    println!("start:{}", Rc::strong_count(&c));
    {
        let boxed: Box<dyn Step> = Box::new(Holder { counter: Rc::clone(&c) });
        boxed.step();
        println!("mid:{}", Rc::strong_count(&c));
    }
    println!("after:{}", Rc::strong_count(&c));
    println!("val:{}", *c.borrow());

    // Loop allocating Box<dyn Step> capturing Rc<RefCell<String>> under tight memory budget;
    // if DynTrait leaks Rc or skips drop, GC would keep every RcBox alive and hit Memory limit.
    let mut i = 0i32;
    while i < 1500 {
        let payload = Rc::new(RefCell::new("payload-string-for-gc-reclaim".to_string()));
        let b: Box<dyn Step> = Box::new(Holder { counter: Rc::clone(&c) });
        b.step();
        let _keep_in_scope = payload;
        i += 1;
    }
    println!("final_rc:{}|final_val:{}", Rc::strong_count(&c), *c.borrow());
    Ok(())
}
"#;
    let (out, vm) = run_entry(
        src,
        VmLimits {
            max_memory_bytes: 256 * 1024,
            max_fuel: 2_000_000,
            ..VmLimits::default()
        },
        false,
    );
    assert_ok_unit(&vm, out);
    assert_eq!(
        vm.stdout,
        "start:1\nmid:2\nafter:1\nval:1\nfinal_rc:1|final_val:1501\n"
    );
}

#[test]
fn phase2a_bug2_dyn_trait_deep_clone_clear_moved_slot_and_call_dyn_by_value() {
    // 1. MeteredHeap::deep_clone_value_gc deep-clones DynTrait's inner box_hid, and clear_moved_slot clears it.
    let mut heap = MeteredHeap::new(1_048_576);
    let rc_hid = heap
        .alloc(HeapObj::RcBox {
            val: Some(Value::I32(99)),
            strong: 1,
            weak: 0,
        })
        .unwrap();
    let struct_hid = heap
        .alloc(HeapObj::Struct {
            struct_id: 0,
            fields: vec![Value::Rc(rc_hid)],
        })
        .unwrap();
    let box_hid = heap.alloc(HeapObj::Box(Value::Heap(struct_hid))).unwrap();
    let dyn_hid = heap
        .alloc(HeapObj::DynTrait {
            vtable_id: 0,
            box_hid,
        })
        .unwrap();

    let cloned_dyn = heap.deep_clone_value(&Value::Heap(dyn_hid)).unwrap();
    let Value::Heap(cloned_dyn_hid) = cloned_dyn else {
        panic!("expected Heap");
    };
    assert_ne!(cloned_dyn_hid, dyn_hid);
    let cloned_box_hid = match heap.get(cloned_dyn_hid).unwrap() {
        HeapObj::DynTrait { box_hid: bh, .. } => *bh,
        other => panic!("expected DynTrait, got {other:?}"),
    };
    assert_ne!(cloned_box_hid, box_hid);
    match heap.get(rc_hid).unwrap() {
        HeapObj::RcBox { strong, .. } => assert_eq!(*strong, 2),
        other => panic!("expected RcBox, got {other:?}"),
    }

    // Clear moved slot on original DynTrait -> inner box becomes Unit, so dropping original does NOT decrement rc_hid!
    heap.clear_moved_slot(dyn_hid, 0).unwrap();
    heap.drop_value(Value::Heap(dyn_hid)).unwrap();
    match heap.get(rc_hid).unwrap() {
        HeapObj::RcBox { strong, .. } => assert_eq!(*strong, 2),
        other => panic!("expected RcBox, got {other:?}"),
    }
    // Dropping cloned DynTrait drops its independent box -> decrements strong from 2 to 1.
    heap.drop_value(Value::Heap(cloned_dyn_hid)).unwrap();
    match heap.get(rc_hid).unwrap() {
        HeapObj::RcBox { strong, .. } => assert_eq!(*strong, 1),
        other => panic!("expected RcBox, got {other:?}"),
    }

    // 2. Op::CallDyn with MethodReceiverKind::Value moves out of HeapObj::Box (clearing to Unit)
    // so subsequent Op::DropVal on the DynTrait cannot double-drop Rc.
    use tine_bc::{BcTraitDesc, BcTraitMethodSig, BcVtable};
    let span = Span::dummy();
    let mut module = BcModule {
        format_version: FORMAT_VERSION,
        entry_fn: Some(0),
        structs: Vec::new(),
        enums: Vec::new(),
        traits: vec![BcTraitDesc {
            name: "Consume".into(),
            methods: vec![BcTraitMethodSig {
                name: "consume".into(),
                receiver: MethodReceiverKind::Value,
                params: Vec::new(),
                ret_ty: CheckedTy::I32,
            }],
            is_object_safe: true,
        }],
        vtables: vec![BcVtable {
            trait_id: 0,
            concrete_ty: CheckedTy::Rc(Box::new(CheckedTy::I32)),
            methods: vec![1],
        }],
        functions: vec![
            BcFunction {
                id: 0,
                name: "main".into(),
                is_closure: false,
                is_async: false,
                param_count: 0,
                capture_count: 0,
                reg_count: 8,
                param_tys: Vec::new(),
                ret_ty: CheckedTy::Usize,
                callees: vec![1],
                source_span: span,
                code: vec![
                    // r0 = Rc::new(7i32)
                    Op::LoadInt {
                        dst: 1,
                        ty: ScalarTy::I32,
                        val: 7,
                    },
                    Op::CallBuiltin {
                        dst: 0,
                        path: "Rc::new".into(),
                        type_args: Vec::new(),
                        args: vec![1],
                    },
                    // r2 = Rc::clone(&r0) -> strong == 2
                    Op::CallBuiltin {
                        dst: 2,
                        path: "Rc::clone".into(),
                        type_args: Vec::new(),
                        args: vec![0],
                    },
                    // r3 = Box::new(r2)
                    Op::CallBuiltin {
                        dst: 3,
                        path: "Box::new".into(),
                        type_args: Vec::new(),
                        args: vec![2],
                    },
                    // r4 = BoxToDyn(r3, vtable 0)
                    Op::BoxToDyn {
                        dst: 4,
                        boxed_val: 3,
                        vtable_id: 0,
                    },
                    // r5 = CallDyn(r4, method 0 = consume(self))
                    Op::CallDyn {
                        dst: 5,
                        dyn_obj: 4,
                        method_idx: 0,
                        args: Vec::new(),
                    },
                    // DropVal(r4) MUST NOT double-drop the moved Rc inside DynTrait's box!
                    Op::DropVal { src: 4 },
                    // r6 = Rc::strong_count(&r0) -> must be 1 (not 0!)
                    Op::CallBuiltin {
                        dst: 6,
                        path: "Rc::strong_count".into(),
                        type_args: Vec::new(),
                        args: vec![0],
                    },
                    Op::Return(6),
                ],
                spans: vec![span; 9],
            },
            BcFunction {
                id: 1,
                name: "Consume::consume".into(),
                is_closure: false,
                is_async: false,
                param_count: 1,
                capture_count: 0,
                reg_count: 2,
                param_tys: vec![CheckedTy::Rc(Box::new(CheckedTy::I32))],
                ret_ty: CheckedTy::I32,
                callees: Vec::new(),
                source_span: span,
                code: vec![
                    Op::DropVal { src: 0 },
                    Op::LoadInt {
                        dst: 1,
                        ty: ScalarTy::I32,
                        val: 42,
                    },
                    Op::Return(1),
                ],
                spans: vec![span; 3],
            },
        ],
        consts: Vec::new(),
        strings: Vec::new(),
        bytes_pool: Vec::new(),
    };
    let _ = &mut module;
    let mut vm = Vm::new(module, false, VmLimits::default()).unwrap();
    let out = vm.run();
    assert_eq!(out, VmOutcome::Finished(Value::Usize(1)));
}

#[test]
fn phase2a_bug3_copied_cloned_strips_single_ref_layer_accurately() {
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let x: u32 = 10;
    let y: u32 = 20;
    let v1: Vec<&u32> = vec![&x, &y];
    let c1: Vec<&u32> = v1.iter().copied().collect();
    let sum1: u32 = c1.iter().map(|r| **r).sum();

    let rx = &x;
    let ry = &y;
    let v2: Vec<&&u32> = vec![&rx, &ry];
    let c2: Vec<&&u32> = v2.iter().copied().collect();
    let sum2: u32 = c2.iter().map(|rr| ***rr).sum();
    let c2_twice: Vec<&u32> = v2.iter().copied().copied().collect();
    let sum2_twice: u32 = c2_twice.iter().map(|r| **r).sum();

    let owned = String::from("dyn_str");
    let sub: &str = &owned[0..3];
    let v_str: Vec<&str> = vec!["lit", &owned, sub];
    let copied_strs: Vec<&str> = v_str.iter().copied().collect();

    let mut hs_owned: HashSet<String> = HashSet::new();
    hs_owned.insert(String::from("alpha"));
    hs_owned.insert(String::from("beta"));
    let cloned_owned: Vec<String> = hs_owned.iter().cloned().collect();

    let s_ref: &str = &owned;
    let once_ref: Vec<&str> = std::iter::once(&s_ref).copied().collect();

    println!(
        "{sum1}|{sum2}|{sum2_twice}|{:?}|{:?}|{:?}",
        copied_strs, cloned_owned, once_ref
    );
    Ok(())
}
"#;
    let (out, vm) = run_entry(src, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert_eq!(
        vm.stdout,
        "30|30|30|[\"lit\", \"dyn_str\", \"dyn\"]|[\"alpha\", \"beta\"]|[\"dyn_str\"]\n"
    );

    // Part 2: Direct VM bytecode test inspecting raw collected Value elements to prove CopiedWait
    // strips exactly one reference layer (StaticStr and DerefStr stay Value::Ref, never HeapObj::Str).
    let span = Span::dummy();
    let code = vec![
        Op::CallBuiltin {
            dst: 0,
            path: "Vec::new".into(),
            type_args: Vec::new(),
            args: Vec::new(),
        },
        Op::LoadStr {
            dst: 1,
            pool_idx: 0,
        },
        Op::LoadStr {
            dst: 2,
            pool_idx: 1,
        },
        Op::CallBuiltin {
            dst: 3,
            path: "String::from".into(),
            type_args: Vec::new(),
            args: vec![2],
        },
        Op::RefLocal {
            dst: 4,
            src: 3,
            is_mut: false,
        },
        Op::UnsizeRef {
            dst: 5,
            src: 4,
            kind: tine_bc::UnsizeRefKind::DerefStr,
        },
        Op::RefLocal {
            dst: 6,
            src: 0,
            is_mut: true,
        },
        Op::CallMethod {
            dst: 7,
            receiver: 6,
            receiver_kind: MethodReceiverKind::RefMut,
            owner: "Vec".into(),
            method: "push".into(),
            type_args: Vec::new(),
            args: vec![1],
        },
        Op::CallMethod {
            dst: 8,
            receiver: 6,
            receiver_kind: MethodReceiverKind::RefMut,
            owner: "Vec".into(),
            method: "push".into(),
            type_args: Vec::new(),
            args: vec![5],
        },
        Op::RefLocal {
            dst: 9,
            src: 0,
            is_mut: false,
        },
        Op::IterMake {
            dst: 10,
            src: 9,
            kind: IterKind::SliceIter,
            extra: None,
        },
        Op::IterAdapt {
            dst: 11,
            iter: 10,
            kind: IterKind::Copied,
            arg: None,
        },
        Op::IterNextJump {
            dst_item: 12,
            iter: 11,
            empty_target: 18,
        },
        Op::IterNextJump {
            dst_item: 13,
            iter: 11,
            empty_target: 18,
        },
        Op::CallBuiltin {
            dst: 14,
            path: "Vec::new".into(),
            type_args: Vec::new(),
            args: Vec::new(),
        },
        Op::RefLocal {
            dst: 15,
            src: 14,
            is_mut: true,
        },
        Op::CallMethod {
            dst: 16,
            receiver: 15,
            receiver_kind: MethodReceiverKind::RefMut,
            owner: "Vec".into(),
            method: "push".into(),
            type_args: Vec::new(),
            args: vec![12],
        },
        Op::CallMethod {
            dst: 17,
            receiver: 15,
            receiver_kind: MethodReceiverKind::RefMut,
            owner: "Vec".into(),
            method: "push".into(),
            type_args: Vec::new(),
            args: vec![13],
        },
        Op::Return(14),
        Op::Return(0),
    ];
    let n_ops = code.len();
    let module = BcModule {
        format_version: FORMAT_VERSION,
        entry_fn: Some(0),
        structs: Vec::new(),
        enums: Vec::new(),
        traits: Vec::new(),
        vtables: Vec::new(),
        functions: vec![BcFunction {
            id: 0,
            name: "main".into(),
            is_closure: false,
            is_async: false,
            param_count: 0,
            capture_count: 0,
            reg_count: 18,
            param_tys: Vec::new(),
            ret_ty: CheckedTy::Unit,
            callees: Vec::new(),
            source_span: span,
            code,
            spans: vec![span; n_ops],
        }],
        consts: Vec::new(),
        strings: vec!["lit".into(), "dyn_str".into()],
        bytes_pool: Vec::new(),
    };
    let mut vm2 = Vm::new(module, false, VmLimits::default()).unwrap();
    let out2 = vm2.run();
    let VmOutcome::Finished(Value::Heap(vec_hid)) = out2 else {
        panic!("expected Finished(Heap(vec)), got {out2:?}");
    };
    let elems = match vm2.heap.get(vec_hid).unwrap() {
        HeapObj::Vec(elems) => elems.clone(),
        other => panic!("expected Vec, got {other:?}"),
    };
    assert_eq!(elems.len(), 2);
    // Element 0 must still be a single StaticStr(&str) Value::Ref (pool_idx 0 = "lit")
    match &elems[0] {
        Value::Ref(p) => {
            assert_eq!(p.root, tine_vm::PlaceRoot::StaticStr(0));
            assert!(p.proj.is_empty());
        }
        other => panic!("expected StaticStr Value::Ref, got {other:?}"),
    }
    // Element 1 must still be Value::Ref pointing to the String heap slot (single deref layer, not Value::Heap)
    match &elems[1] {
        Value::Ref(p) => {
            assert!(matches!(p.root, tine_vm::PlaceRoot::Heap(_)));
            assert!(p.proj.is_empty());
        }
        other => panic!("expected DerefStr Value::Ref, got {other:?}"),
    }
}

#[test]
fn phase2a_precharges_builtin_fuel_before_native_execution() {
    // Prove that with a tight fuel_limit, expensive built-ins fail with LimitKind::Fuel
    // BEFORE allocating native results or running the expensive native work.
    let cases = [
        (
            "sha256_str",
            r#"
use tine_std::prelude::*;
use tine_std::hash::sha256_str;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let big = "a".repeat(20_000);
    let _h = sha256_str(&big);
    Ok(())
}
"#,
            2_500u64,
        ),
        (
            "blake3_str",
            r#"
use tine_std::prelude::*;
use tine_std::hash::blake3_str;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let big = "b".repeat(20_000);
    let _h = blake3_str(&big);
    Ok(())
}
"#,
            2_500u64,
        ),
        (
            "regex_new",
            r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let pat = "a".repeat(4_000);
    let _r = Regex::new(&pat);
    Ok(())
}
"#,
            2_000u64,
        ),
        (
            "regex_find_all",
            r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let re = Regex::new("[a-z]+").unwrap();
    let hay = "abc ".repeat(5_000);
    let _m = re.find_all(&hay);
    Ok(())
}
"#,
            2_000u64,
        ),
        (
            "json_parse",
            r#"
use tine_std::prelude::*;
use tine_std::json::parse;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let s = format!("\"{}\"", "x".repeat(20_000));
    let _j = parse(&s);
    Ok(())
}
"#,
            2_000u64,
        ),
        (
            "slice_sort",
            r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let mut v = vec![9i64; 10_000];
    v.sort();
    Ok(())
}
"#,
            5_000u64,
        ),
        (
            "diff_lines",
            r#"
use tine_std::prelude::*;
use tine_std::diff::diff_lines;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let a = "line\n".repeat(4_000);
    let b = "line\n".repeat(4_000);
    let _d = diff_lines(&a, &b);
    Ok(())
}
"#,
            5_000u64,
        ),
        (
            "csv_parse",
            r#"
use tine_std::prelude::*;
use tine_std::csv::parse;
pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let data = "a,b,c\n".repeat(4_000);
    let _rows = parse(&data);
    Ok(())
}
"#,
            5_000u64,
        ),
    ];

    for (label, src, tight_limit) in cases {
        let module = compile(src);
        let mut vm_tight = Vm::new(
            module.clone(),
            false,
            VmLimits {
                max_fuel: tight_limit,
                ..VmLimits::default()
            },
        )
        .unwrap();
        let out_tight = vm_tight.run();
        assert_eq!(
            out_tight,
            VmOutcome::LimitExceeded(LimitKind::Fuel),
            "{label}: expected Fuel limit with max_fuel={tight_limit}"
        );
        // Verify fuel_used stopped BEFORE applying the expensive builtin's pre_fuel
        assert!(
            vm_tight.fuel_used < tight_limit,
            "{label}: fuel_used ({}) should remain strictly below tight_limit ({tight_limit}) when pre-charge rejects",
            vm_tight.fuel_used
        );

        // With generous budget, completes and records calibrated fuel >= tight_limit
        let mut vm_ok = Vm::new(module, false, VmLimits::default()).unwrap();
        let out_ok = vm_ok.run();
        assert_ok_unit(&vm_ok, out_ok);
        assert!(
            vm_ok.fuel_used > tight_limit,
            "{label}: completed fuel_used ({}) should exceed tight_limit ({tight_limit})",
            vm_ok.fuel_used
        );
    }
}

#[test]
fn phase2a_sort_unstable_by_and_by_key_are_deterministic_merge_sort() {
    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let mut pairs = vec![(2i32, "a"), (1, "b"), (2, "c"), (1, "d")];
    pairs.sort_unstable_by(|x, y| x.0.cmp(&y.0));
    let mut keys = vec![(2i32, "a"), (1, "b"), (2, "c"), (1, "d")];
    keys.sort_unstable_by_key(|x| x.0);
    println!("{pairs:?}|{keys:?}");
    Ok(())
}
"#;
    let (out, vm) = run_entry(src, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
    assert_eq!(
        vm.stdout,
        "[(1, \"b\"), (1, \"d\"), (2, \"a\"), (2, \"c\")]|[(1, \"b\"), (1, \"d\"), (2, \"a\"), (2, \"c\")]\n"
    );
}

#[test]
fn phase4_snapshot_restore_recovery_after_fuel_and_memory_limits_is_bit_exact() {
    let src = r#"
use tine_std::prelude::*;
use std::rc::Rc;

fn step_helper(idx: usize, acc: &mut Vec<String>) -> usize {
    let tag = format!("item-{idx}");
    acc.push(tag);
    idx * 3 + 1
}

pub async fn run(cx: Cx) -> Result<()> {
    let _ = cx;
    let mut items: Vec<String> = Vec::new();
    let mut sum: usize = 0;
    let shared = Rc::new(String::from("prefix"));
    let mut map: BTreeMap<usize, String> = BTreeMap::new();
    for i in 0..15usize {
        sum += step_helper(i, &mut items);
        let c = Rc::clone(&shared);
        map.insert(i, format!("{c}:{sum}"));
        if i % 4 == 0 {
            println!("step={i};sum={sum};len={}", items.len());
        }
    }
    let pairs: Vec<String> = items
        .iter()
        .enumerate()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    let mut nums = vec![5i64, 2, 9, 1, 7];
    nums.sort_by_key(|x| -*x);
    println!("pairs={}|nums={nums:?}|m14={}", pairs.len(), map.get(&14).unwrap());
    Ok(())
}
"#;
    let module = Arc::new(compile(src));

    // Uninterrupted baseline
    let mut baseline_vm = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let base_out = baseline_vm.run();
    assert_ok_unit(&baseline_vm, base_out);
    let expected_stdout = baseline_vm.stdout.clone();
    let total_fuel = baseline_vm.fuel_used;
    let peak_mem = baseline_vm.heap.peak_bytes;
    assert!(total_fuel > 100);
    assert!(peak_mem > 1024);

    // 1. Fuel exhaustion recovery across dense fuel checkpoints (multi-hop recovery)
    for step_budget in [7u64, 19, 53, 127, 331] {
        let mut cur_vm = Vm::new(
            Arc::clone(&module),
            false,
            VmLimits {
                max_fuel: step_budget,
                ..VmLimits::default()
            },
        )
        .unwrap();

        let mut hops = 0usize;
        loop {
            match cur_vm.run() {
                VmOutcome::Finished(val) => {
                    assert_ok_unit(&cur_vm, VmOutcome::Finished(val));
                    break;
                }
                VmOutcome::LimitExceeded(LimitKind::Fuel) => {
                    hops += 1;
                    assert!(hops < 500, "too many recovery hops for step_budget={step_budget}");
                    let snap = VmSnapshotData::from_vm(&cur_vm);
                    let mut restored = snap.into_vm(Arc::clone(&module)).unwrap();
                    let next_limits = VmLimits {
                        max_fuel: cur_vm.fuel_used.saturating_add(step_budget),
                        ..VmLimits::default()
                    };
                    restored.resume_after_limit(next_limits).unwrap();
                    cur_vm = restored;
                }
                other => panic!("unexpected outcome during fuel recovery: {other:?}"),
            }
        }
        assert!(hops >= 1);
        assert_eq!(
            cur_vm.stdout, expected_stdout,
            "stdout mismatch after {hops} fuel recovery hops (step_budget={step_budget})"
        );
    }

    // 2. Memory exhaustion recovery (start tight -> mem_exhausted -> snapshot -> raise limit -> bit-exact)
    let tight_mem = (peak_mem / 2).max(512);
    let mut mem_vm = Vm::new(
        Arc::clone(&module),
        false,
        VmLimits {
            max_memory_bytes: tight_mem,
            ..VmLimits::default()
        },
    )
    .unwrap();
    let mem_out = mem_vm.run();
    assert_eq!(mem_out, VmOutcome::LimitExceeded(LimitKind::Memory));
    assert!(mem_vm.finished);
    assert!(!mem_vm.frames.is_empty());

    let snap_mem = VmSnapshotData::from_vm(&mem_vm);
    let mut restored_mem = snap_mem.into_vm(Arc::clone(&module)).unwrap();

    // Reject restoring with max_memory_bytes below current heap.used_bytes
    if mem_vm.heap.used_bytes > 8 {
        assert!(matches!(
            restored_mem.resume_after_limit(VmLimits {
                max_memory_bytes: mem_vm.heap.used_bytes - 1,
                ..VmLimits::default()
            }),
            Err(VmError::SnapshotMismatch(_))
        ));
    }

    restored_mem
        .resume_after_limit(VmLimits {
            max_memory_bytes: peak_mem.saturating_mul(4),
            ..VmLimits::default()
        })
        .unwrap();
    let recovered_out = restored_mem.run();
    assert_ok_unit(&restored_mem, recovered_out);
    assert_eq!(restored_mem.stdout, expected_stdout);

    // 3. Finished VM (`frames.is_empty()`) cannot be resumed via `resume_after_limit`.
    assert!(matches!(
        restored_mem.resume_after_limit(VmLimits::default()),
        Err(VmError::AlreadyFinished)
    ));
}

#[test]
fn wave3_a5_drop_hygiene_closures_siblings_match_and_collect() {
    let src = r#"
        use tine_std::prelude::*;
        use std::rc::Rc;
        use std::cell::RefCell;

        struct Pair {
            a: Rc<RefCell<i32>>,
            b: Rc<RefCell<i32>>,
        }

        enum Hold {
            A(Rc<RefCell<i32>>),
            B(Rc<RefCell<i32>>),
            NoneVal,
        }

        #[derive(Debug)]
        struct MyErr {
            tag: Rc<RefCell<i32>>,
        }
        impl std::fmt::Display for MyErr {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("myerr")
            }
        }
        impl std::error::Error for MyErr {}

        fn call_once_generic<F: FnOnce() -> i64>(f: F) -> i64 {
            f()
        }

        fn fail_if(should_fail: bool, v: i32) -> Result<i32> {
            if should_fail {
                Err(TineError::Other("boom".to_string()))
            } else {
                Ok(v)
            }
        }

        fn make_tuple_with_try(r: Rc<RefCell<i32>>, should_fail: bool) -> Result<(Rc<RefCell<i32>>, i32)> {
            Ok((r, fail_if(should_fail, 1)?))
        }

        fn make_vec_with_try(r: Rc<RefCell<i32>>, should_fail: bool) -> Result<Vec<Rc<RefCell<i32>>>> {
            let v = vec![r, Rc::new(RefCell::new(fail_if(should_fail, 2)?))];
            Ok(v)
        }

        fn make_struct_with_try(r: Rc<RefCell<i32>>, should_fail: bool) -> Result<Pair> {
            Ok(Pair {
                a: r,
                b: Rc::new(RefCell::new(fail_if(should_fail, 3)?)),
            })
        }

        fn make_enum_with_try(r: Rc<RefCell<i32>>, should_fail: bool) -> Result<Hold> {
            let _ = fail_if(should_fail, 4)?;
            Ok(Hold::A(r))
        }

        fn pair_fn_take(_x: Rc<RefCell<i32>>, y: i32) -> i32 {
            y
        }

        fn call_fn_with_try(r: Rc<RefCell<i32>>, should_fail: bool) -> Result<i32> {
            Ok(pair_fn_take(r, fail_if(should_fail, 5)?))
        }

        struct Sink {
            keep: Rc<RefCell<i32>>,
        }
        impl Sink {
            fn take_self(self, _v: i32) -> i32 {
                1
            }
        }

        fn call_method_with_try(r: Rc<RefCell<i32>>, should_fail: bool) -> Result<i32> {
            let s = Sink { keep: r };
            Ok(s.take_self(fail_if(should_fail, 6)?))
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let master = Rc::new(RefCell::new(0i32));

            // 1. Owned FnOnce concrete closure (not consuming captured Rc inside body) drops on call
            let c_cap = Rc::clone(&master);
            let f_once = move || {
                let _ = &c_cap;
                42i64
            };
            assert_eq!(Rc::strong_count(&master), 2);
            let _ = call_once_generic(f_once);
            assert_eq!(Rc::strong_count(&master), 1);

            let c_cap2 = Rc::clone(&master);
            let direct_once = move || {
                if false { drop(c_cap2); }
                99i64
            };
            assert_eq!(Rc::strong_count(&master), 2);
            let _ = direct_once();
            assert_eq!(Rc::strong_count(&master), 1);

            // 2. CheckedTy::DynError and unused CheckedTy::Iterator drop cleanly
            {
                let e: Box<dyn std::error::Error> = Box::new(MyErr { tag: Rc::clone(&master) });
                assert_eq!(Rc::strong_count(&master), 2);
                let _ = &e;
            }
            assert_eq!(Rc::strong_count(&master), 1);

            {
                let items = vec![Rc::clone(&master), Rc::clone(&master)];
                let _unused_iter = items.into_iter().map(|x| x);
                assert_eq!(Rc::strong_count(&master), 3);
            }
            assert_eq!(Rc::strong_count(&master), 1);

            // 3. Sibling '?' temp drops across Tuple, Vec, Struct, Enum, CallFn, CallMethod
            assert!(make_tuple_with_try(Rc::clone(&master), true).is_err());
            assert_eq!(Rc::strong_count(&master), 1);
            assert!(make_vec_with_try(Rc::clone(&master), true).is_err());
            assert_eq!(Rc::strong_count(&master), 1);
            assert!(make_struct_with_try(Rc::clone(&master), true).is_err());
            assert_eq!(Rc::strong_count(&master), 1);
            assert!(make_enum_with_try(Rc::clone(&master), true).is_err());
            assert_eq!(Rc::strong_count(&master), 1);
            assert!(call_fn_with_try(Rc::clone(&master), true).is_err());
            assert_eq!(Rc::strong_count(&master), 1);
            assert!(call_method_with_try(Rc::clone(&master), true).is_err());
            assert_eq!(Rc::strong_count(&master), 1);

            // 4. Iterator::collect::<Result<Vec<Rc<_>>>> Err drops already-collected Rc elements
            let collected: Result<Vec<Rc<RefCell<i32>>>> = vec![0i32, 1, 2]
                .into_iter()
                .map(|idx| {
                    if idx == 2 {
                        Err(TineError::Other("stop".to_string()))
                    } else {
                        Ok(Rc::clone(&master))
                    }
                })
                .collect();
            assert!(collected.is_err());
            assert_eq!(Rc::strong_count(&master), 1);

            // 5. Partial move from (*boxed).field does NOT clear the entire Box
            let boxed = Box::new((Rc::clone(&master), Rc::clone(&master)));
            assert_eq!(Rc::strong_count(&master), 3);
            let first = (*boxed).0;
            assert_eq!(Rc::strong_count(&master), 3);
            drop(first);
            assert_eq!(Rc::strong_count(&master), 2);
            drop(boxed);
            assert_eq!(Rc::strong_count(&master), 1);

            // 6. Match with ref+guard arm + value-moving arm does NOT double-drop owned scrutinee
            let opt = Some(Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 2);
            let picked = match opt {
                Some(ref r) if *r.borrow() > 100 => -1,
                Some(moved) => {
                    assert_eq!(Rc::strong_count(&master), 2);
                    drop(moved);
                    1
                }
                None => 0,
            };
            assert_eq!(picked, 1);
            assert_eq!(Rc::strong_count(&master), 1);

            // 7. Or-pattern inside tuple: failing sibling field does NOT prematurely clear first alt
            let scrut = (Hold::A(Rc::clone(&master)), false);
            assert_eq!(Rc::strong_count(&master), 2);
            let out_or = match scrut {
                (Hold::A(v) | Hold::B(v), true) => {
                    drop(v);
                    10
                }
                (Hold::A(v) | Hold::B(v), false) => {
                    drop(v);
                    20
                }
                _ => 30,
            };
            assert_eq!(out_or, 20);
            assert_eq!(Rc::strong_count(&master), 1);

            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src, VmLimits::default(), false);
    assert_ok_unit(&vm, out);
}

#[test]
fn wave3_a1_gc_rooting_across_iter_fmt_join_and_post_gc_recheck() {
    // 1. Verify post-GC over-budget returns LimitKind::Memory cleanly
    let oom_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut keep: Vec<String> = Vec::new();
            for i in 0..40 {
                keep.push(format!("keep_item_{i:04}_payload_padding_bytes"));
            }
            println!("{}", keep.len());
            Ok(())
        }
    "#;
    let (oom_out, _oom_vm) = run_entry(
        oom_src,
        VmLimits {
            max_memory_bytes: 1024,
            ..VmLimits::default()
        },
        false,
    );
    assert_eq!(oom_out, VmOutcome::LimitExceeded(LimitKind::Memory));

    // 2. Drive active_iter (Enumerate + Zip + MapIter + closure) and active_fmt (nested Debug)
    // under frequent GC pressure so GC collects mid-step while active_iter/active_fmt/active_join exist.
    let gc_src = r#"
        use tine_std::prelude::*;

        async fn leaf(tag: String, cx: &Cx) -> Result<String> {
            let tick = cx.clock.now().await?;
            Ok(format!("{tag}:{tick}"))
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let mut acc = 0usize;
            for step in 0..15 {
                let garbage = format!("discard_me_{step}_{}", "x".repeat(48));
                let _ = garbage.len();

                let mut map = BTreeMap::new();
                map.insert("a".to_string(), format!("val_a_{step}"));
                map.insert("b".to_string(), format!("val_b_{step}"));
                let left: Vec<String> = vec![format!("L{step}"), format!("R{step}")];
                for (i, ((k, v), l)) in map.iter().zip(left.iter()).enumerate() {
                    let msg = format!("{i}:{k}={v}:{l:?}");
                    acc += msg.len();
                }
            }
            let r_all = join_all(vec![leaf("x".to_string(), &cx), leaf("y".to_string(), &cx)]).await;
            let (win_idx, win_res, rem) = join_any(vec![leaf("w".to_string(), &cx), leaf("z".to_string(), &cx)]).await?;
            let _ = rem;
            println!("{}:{}:{}:{}", acc, r_all.len(), win_idx, win_res?);
            Ok(())
        }
    "#;
    let module = Arc::new(compile(gc_src));
    // Run baseline with large heap first, then tight heap forcing repeated GCs
    let mut base_vm = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let mut tick = 10i64;
    let mut base_out = base_vm.run();
    while let VmOutcome::HostCall(_) = base_out {
        tick += 1;
        base_out = base_vm.resume(Ok(JsonValue::Int(tick)));
    }
    assert_ok_unit(&base_vm, base_out);

    let mut tight_vm = Vm::new(
        Arc::clone(&module),
        false,
        VmLimits {
            max_memory_bytes: 8192,
            ..VmLimits::default()
        },
    )
    .unwrap();
    let mut tick2 = 10i64;
    let mut tight_out = tight_vm.run();
    while let VmOutcome::HostCall(_) = tight_out {
        tick2 += 1;
        tight_out = tight_vm.resume(Ok(JsonValue::Int(tick2)));
    }
    assert_ok_unit(&tight_vm, tight_out);
    assert!(tight_vm.gc_stats().0 > 0, "expected GC cycles under tight 8 KiB budget");
    assert_eq!(tight_vm.stdout, base_vm.stdout);
}

#[test]
fn wave3_a2_replayable_resume_after_limit_all_mutating_builtins() {
    let src = r#"
        use tine_std::prelude::*;
        use std::rc::{Rc, Weak};
        use std::cell::RefCell;

        async fn helper(n: i64) -> i64 {
            n + 1
        }

        pub async fn run(cx: Cx) -> Result<()> {
            // Vec pop / append
            let mut v = vec![10i64, 20, 30];
            let p1 = v.pop();
            let mut v2 = vec![40i64, 50];
            v.append(&mut v2);
            assert_eq!(p1, Some(30));
            assert_eq!(v, vec![10, 20, 40, 50]);
            assert!(v2.is_empty());

            // Option take / replace
            let mut opt = Some("hello".to_string());
            let old1 = opt.replace("world".to_string());
            let old2 = opt.take();
            assert_eq!(old1, Some("hello".to_string()));
            assert_eq!(old2, Some("world".to_string()));
            assert_eq!(opt, None);

            // Map insert / remove / entry or_default
            let mut bm: BTreeMap<String, i64> = BTreeMap::new();
            assert_eq!(bm.insert("k1".to_string(), 1), None);
            assert_eq!(bm.insert("k1".to_string(), 2), Some(1));
            assert_eq!(bm.remove("k1"), Some(2));
            *bm.entry("k2".to_string()).or_default() += 7;
            assert_eq!(bm.get("k2"), Some(&7));

            // Weak::upgrade + RefCell borrows
            let rc = Rc::new(RefCell::new(100i64));
            let w = Rc::downgrade(&rc);
            {
                let u = w.upgrade().unwrap();
                let _g1 = u.borrow();
                assert!(u.try_borrow_mut().is_err());
                assert!(u.try_borrow().is_ok());
            }
            {
                let mut g = rc.borrow_mut();
                *g += 5;
            }
            assert_eq!(*rc.borrow(), 105);

            // into_iter on Vec / Map / Set
            let sum_v: i64 = vec![1i64, 2, 3].into_iter().sum();
            let sum_m: i64 = bm.into_iter().map(|(_, v)| v).sum();
            let mut bs = BTreeSet::new();
            bs.insert(4i64);
            let sum_s: i64 = bs.into_iter().sum();

            // format! / Debug formatting
            let dbg = format!("{v:?}:{sum_v}:{sum_m}:{sum_s}");

            // AwaitFuture / join_all / join_any
            let f = helper(11);
            let fv = f.await;
            let joined = join_all(vec![helper(1), helper(2)]).await;
            let (idx, win, _) = join_any(vec![helper(9), helper(10)]).await?;

            // sort_by_key + rand.shuffle
            let mut ks = vec![30i64, 10, 20];
            ks.sort_by_key(|x| *x);
            cx.rand.shuffle(&mut ks).await?;

            println!("{dbg}:{fv}:{}:{idx}:{win}:{}", joined.len(), ks.len());
            Ok(())
        }
    "#;

    let module = Arc::new(compile(src));

    // Uninterrupted baseline
    let mut base_vm = Vm::new(Arc::clone(&module), false, VmLimits::default()).unwrap();
    let mut base_out = base_vm.run();
    while let VmOutcome::HostCall(_) = base_out {
        base_out = base_vm.resume(Ok(JsonValue::Int(0)));
    }
    assert_ok_unit(&base_vm, base_out);
    let expected_stdout = base_vm.stdout.clone();

    // Replay on EVERY single 3-fuel boundary (hitting Fuel limit mid-CallMethod, AwaitFuture, SortKey, RandShuffle, etc.)
    let mut vm = Vm::new(
        Arc::clone(&module),
        false,
        VmLimits {
            max_fuel: 3,
            ..VmLimits::default()
        },
    )
    .unwrap();
    let mut hops = 0usize;
    let mut prev_fuel = 0u64;
    let mut fuel_step = 3u64;
    let mut next_budget = |cur_fuel: u64| {
        if cur_fuel == prev_fuel {
            fuel_step = fuel_step.saturating_mul(2);
        } else {
            prev_fuel = cur_fuel;
            fuel_step = 3;
        }
        cur_fuel.saturating_add(fuel_step)
    };
    let mut finished_ok = false;
    loop {
        if finished_ok {
            break;
        }
        match vm.run() {
            VmOutcome::Finished(v) => {
                assert_ok_unit(&vm, VmOutcome::Finished(v));
                break;
            }
            VmOutcome::HostCall(_) => {
                let res = vm.resume(Ok(JsonValue::Int(0)));
                match res {
                    VmOutcome::Finished(v) => {
                        assert_ok_unit(&vm, VmOutcome::Finished(v));
                        break;
                    }
                    VmOutcome::LimitExceeded(LimitKind::Fuel | LimitKind::Memory) => {
                        hops += 1;
                        assert!(hops < 5000);
                        let new_max = next_budget(vm.fuel_used);
                        let snap = VmSnapshotData::from_vm(&vm);
                        let mut restored = snap.into_vm(Arc::clone(&module)).unwrap();
                        restored
                            .resume_after_limit(VmLimits {
                                max_fuel: new_max,
                                ..VmLimits::default()
                            })
                            .unwrap();
                        vm = restored;
                        // Re-deliver pending host reply after limit on resume_inner
                        while vm.pending_host_call.is_some() {
                            match vm.resume(Ok(JsonValue::Int(0))) {
                                VmOutcome::Finished(v) => {
                                    assert_ok_unit(&vm, VmOutcome::Finished(v));
                                    finished_ok = true;
                                    break;
                                }
                                VmOutcome::LimitExceeded(LimitKind::Fuel | LimitKind::Memory) => {
                                    hops += 1;
                                    assert!(hops < 5000);
                                    let retry_max = next_budget(vm.fuel_used);
                                    let snap2 = VmSnapshotData::from_vm(&vm);
                                    let mut restored2 = snap2.into_vm(Arc::clone(&module)).unwrap();
                                    restored2
                                        .resume_after_limit(VmLimits {
                                            max_fuel: retry_max,
                                            ..VmLimits::default()
                                        })
                                        .unwrap();
                                    vm = restored2;
                                }
                                VmOutcome::HostCall(_) => break,
                                other => panic!("unexpected after host resume: {other:?}"),
                            }
                        }
                    }
                    VmOutcome::HostCall(_) => continue,
                    other => panic!("unexpected resume outcome: {other:?}"),
                }
            }
            VmOutcome::LimitExceeded(LimitKind::Fuel | LimitKind::Memory) => {
                hops += 1;
                assert!(hops < 5000);
                let new_max = next_budget(vm.fuel_used);
                let snap = VmSnapshotData::from_vm(&vm);
                let mut restored = snap.into_vm(Arc::clone(&module)).unwrap();
                restored
                    .resume_after_limit(VmLimits {
                        max_fuel: new_max,
                        ..VmLimits::default()
                    })
                    .unwrap();
                vm = restored;
            }
            other => panic!("unexpected run outcome: {other:?}"),
        }
    }
    assert!(hops > 20, "expected many tiny fuel hops, got {hops}");
    assert_eq!(vm.stdout, expected_stdout);

    // Direct memory-limit replay check on mutating builtins (`Vec::pop`, `Vec::append`, `RefCell::borrow`)
    let mem_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut v1 = vec![1i64, 2, 3];
            let mut v2 = vec![4i64, 5];
            v1.append(&mut v2);
            let popped = v1.pop();
            println!("{}:{:?}:{}", v1.len(), popped, v2.len());
            Ok(())
        }
    "#;
    let mem_mod = Arc::new(compile(mem_src));
    let mut full_vm = Vm::new(Arc::clone(&mem_mod), false, VmLimits::default()).unwrap();
    let fout = full_vm.run();
    assert_ok_unit(&full_vm, fout);

    // Trigger Limit::Memory just below peak, then raise limit and resume — result must match 1:1
    let tight = full_vm.heap.peak_bytes.saturating_sub(16).max(64);
    let mut mvm = Vm::new(
        Arc::clone(&mem_mod),
        false,
        VmLimits {
            max_memory_bytes: tight,
            ..VmLimits::default()
        },
    )
    .unwrap();
    assert_eq!(mvm.run(), VmOutcome::LimitExceeded(LimitKind::Memory));
    let snap = VmSnapshotData::from_vm(&mvm);
    let mut rvm = snap.into_vm(Arc::clone(&mem_mod)).unwrap();
    rvm.resume_after_limit(VmLimits {
        max_memory_bytes: full_vm.heap.peak_bytes.saturating_mul(2),
        ..VmLimits::default()
    })
    .unwrap();
    let rout = rvm.run();
    assert_ok_unit(&rvm, rout);
    assert_eq!(rvm.stdout, full_vm.stdout);
}

#[test]
fn wave3_a4_a6_a7_a8_heap_iter_and_fuel_hardening() {
    // A4: deep_clone_value_gc handles RcBox, Weak, RefGuard, Closure, DynError, Iter and rejects non-Clone
    let mut heap = MeteredHeap::new(1024 * 1024);
    let inner_rc = heap
        .alloc(HeapObj::RcBox {
            val: Some(Value::I64(77)),
            strong: 1,
            weak: 0,
        })
        .unwrap();
    let cloned_rc = heap.deep_clone_value(&Value::Rc(inner_rc)).unwrap();
    assert_eq!(cloned_rc, Value::Rc(inner_rc));
    assert!(matches!(
        heap.get(inner_rc).unwrap(),
        HeapObj::RcBox { strong: 2, .. }
    ));

    let closure_hid = heap
        .alloc(HeapObj::Closure {
            fn_idx: 0,
            captures: vec![tine_vm::heap::ClosureCapture::Owned(Value::Rc(inner_rc))],
        })
        .unwrap();
    let cloned_closure = heap.deep_clone_value(&Value::Heap(closure_hid)).unwrap();
    let Value::Heap(cloned_chid) = cloned_closure else {
        panic!("expected cloned Heap closure");
    };
    assert_ne!(cloned_chid, closure_hid);
    assert!(matches!(
        heap.get(inner_rc).unwrap(),
        HeapObj::RcBox { strong: 3, .. }
    ));
    heap.drop_value(cloned_closure).unwrap();
    assert!(matches!(
        heap.get(inner_rc).unwrap(),
        HeapObj::RcBox { strong: 2, .. }
    ));

    let cell_hid = heap
        .alloc(HeapObj::RefCell {
            val: Value::I64(1),
            borrow_state: 1,
        })
        .unwrap();
    let shared_guard = heap
        .alloc(HeapObj::RefGuard {
            cell_hid,
            is_mut: false,
            active: true,
        })
        .unwrap();
    let cloned_guard = heap.deep_clone_value(&Value::RefGuard(shared_guard)).unwrap();
    assert!(matches!(cloned_guard, Value::RefGuard(id) if id != shared_guard));
    assert!(matches!(
        heap.get(cell_hid).unwrap(),
        HeapObj::RefCell { borrow_state: 2, .. }
    ));
    heap.drop_value(cloned_guard).unwrap();
    assert!(matches!(
        heap.get(cell_hid).unwrap(),
        HeapObj::RefCell { borrow_state: 1, .. }
    ));

    let mut_guard = heap
        .alloc(HeapObj::RefGuard {
            cell_hid,
            is_mut: true,
            active: true,
        })
        .unwrap();
    assert!(matches!(
        heap.deep_clone_value(&Value::RefGuard(mut_guard)),
        Err(VmError::InvalidBytecode(_))
    ));

    let fmt_hid = heap
        .alloc(HeapObj::Formatter(tine_vm::heap::FmtState {
            buf: String::new(),
            width: None,
            precision: None,
            fill: ' ',
            align: None,
            sign_plus: false,
            alternate: false,
            sign_zero: false,
        }))
        .unwrap();
    assert!(matches!(
        heap.deep_clone_value(&Value::Heap(fmt_hid)),
        Err(VmError::InvalidBytecode(_))
    ));

    // A7: sync_slot_cost does NOT erase reserved with_capacity headroom
    let v_cap_hid = heap
        .alloc_with_cost(HeapObj::Vec(vec![Value::I64(1)]), 24 + 100 * 24)
        .unwrap();
    let before_used = heap.used_bytes;
    heap.sync_slot_cost(v_cap_hid).unwrap();
    assert_eq!(heap.used_bytes, before_used);
    assert_eq!(heap.slots[v_cap_hid.0 as usize].byte_cost, 24 + 100 * 24);
    heap.shrink_slot_cost(v_cap_hid).unwrap();
    assert!(heap.used_bytes < before_used);

    // A6: reverse iteration on Take / Skip / Enumerate / Zip rejects with InvalidBytecode
    let test_rev_invalid = |kind_fn: &dyn Fn(tine_vm::HeapId) -> IterNode| {
        let f = make_test_bc_fn(
            0,
            "run",
            vec![],
            CheckedTy::Unit,
            2,
            vec![
                Op::LoadUnit { dst: 0 },
                Op::IterMake {
                    dst: 0,
                    src: 0,
                    kind: IterKind::Empty,
                    extra: None,
                },
                Op::IterNext { dst_opt: 1, iter: 0 },
                Op::Return(1),
            ],
        );
        let m = Arc::new(make_test_module(vec![f], Vec::new()));
        let mut vm = Vm::new(m, false, VmLimits::default()).unwrap();
        let src_iter = vm.heap.alloc(HeapObj::Iter(IterNode::Empty)).unwrap();
        let ad_iter = vm.heap.alloc(HeapObj::Iter(kind_fn(src_iter))).unwrap();
        let rev_iter = vm.heap.alloc(HeapObj::Iter(IterNode::Rev { inner: ad_iter })).unwrap();
        // Replace op[1..3] via direct step on active_iter with rev_iter
        vm.frames.push(tine_vm::vm::CallFrame {
            fn_idx: 0,
            pc: 1,
            regs: vec![Value::Unit, Value::Unit],
            capture_aliases: Vec::new(),
            return_target: tine_vm::vm::ReturnTarget::TopLevel,
            fn_fuel: 0,
            active_iter: Some(tine_vm::iter::IterEvalState::for_next(rev_iter, 0)),
            active_fmt: None,
            active_sort_by: None,
            active_sort_key: None,
            active_join: None,
        });
        // Run from active frame
        vm.frames.remove(0);
        let out = vm.run();
        assert!(
            matches!(out, VmOutcome::Error(VmError::InvalidBytecode(_))),
            "expected InvalidBytecode on reverse adapter, got {out:?}"
        );
    };
    test_rev_invalid(&|inner| IterNode::Take { inner, remaining: 2 });
    test_rev_invalid(&|inner| IterNode::Skip { inner, remaining: 1 });
    test_rev_invalid(&|inner| IterNode::Enumerate { inner, count: 0 });
    test_rev_invalid(&|inner| IterNode::Zip {
        left: inner,
        right: inner,
    });

    // A7: HashMap::into_keys drops ALL unconsumed Rc values cleanly, AND MapIntoIter drop with advanced `back` drops `idx >= back`!
    let rev_map_src = r#"
        use tine_std::prelude::*;
        use std::rc::Rc;
        use std::cell::RefCell;

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let master = Rc::new(RefCell::new(0i32));
            let mut hm: HashMap<String, Rc<RefCell<i32>>> = HashMap::new();
            hm.insert("a".to_string(), Rc::clone(&master));
            hm.insert("b".to_string(), Rc::clone(&master));
            hm.insert("c".to_string(), Rc::clone(&master));
            assert_eq!(Rc::strong_count(&master), 4);
            let mut it = hm.into_keys();
            let k1 = it.next().unwrap();
            assert!(!k1.is_empty());
            assert_eq!(Rc::strong_count(&master), 3);
            drop(it);
            assert_eq!(Rc::strong_count(&master), 1);

            // A8: Default::default charges fuel & Slice::sort prechecks clone memory
            let _v: Vec<i64> = Default::default();
            let mut nums = vec![5i64, 2, 9, 1];
            nums.sort();
            assert_eq!(nums, vec![1, 2, 5, 9]);
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(rev_map_src, VmLimits::default(), false);
    assert_ok_unit(&vm, out);

    // Direct heap test: MapIntoIter with both `front` and `back` advanced (entries outside `front..back`) drops unused `idx >= back` halves cleanly!
    let mut mheap = MeteredHeap::new(1024 * 1024);
    let mrc = mheap
        .alloc(HeapObj::RcBox {
            val: Some(Value::I64(1)),
            strong: 5,
            weak: 0,
        })
        .unwrap();
    let miter = mheap
        .alloc(HeapObj::Iter(IterNode::MapIntoIter {
            entries: vec![
                (Value::Rc(mrc), Value::I64(10)), // idx < front: key dropped, val already consumed
                (Value::Rc(mrc), Value::I64(20)), // in front..back: both dropped
                (Value::Rc(mrc), Value::I64(30)), // in front..back: both dropped
                (Value::Rc(mrc), Value::I64(40)), // idx >= back: unused half STILL dropped!
            ],
            front: 1,
            back: 3,
            kind: tine_vm::iter::MapIntoKind::Values,
        }))
        .unwrap();
    mheap.drop_value(Value::Heap(miter)).unwrap();
    assert!(matches!(
        mheap.get(mrc).unwrap(),
        HeapObj::RcBox { strong: 1, .. }
    ));

    // Verify Default::default charges fuel
    let def_mod = compile(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let _v: Vec<i64> = Default::default();
            Ok(())
        }
    "#,
    );
    let mut def_vm = Vm::new(Arc::new(def_mod), false, VmLimits::default()).unwrap();
    let d_out = def_vm.run();
    assert_ok_unit(&def_vm, d_out);
    assert!(def_vm.fuel_used >= 6);
}

#[test]
fn wave3_b8_c1_c5_runtime_parity() {
    let src = r#"
        use tine_std::prelude::*;
        use tine_std::{diff, json};

        #[derive(Default)]
        struct EntryItem {
            count: i64,
            tag: String,
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;

            // B8: unified_diff_file & unified_diff_bytes parity
            let df_mod = diff::unified_diff_file(Some("a\nb\n"), Some("a\nc\n"), "f.txt");
            let df_create = diff::unified_diff_file(None, Some("new\n"), "add.txt");
            let df_del = diff::unified_diff_file(Some("old\n"), None, "del.txt");
            let db = diff::unified_diff_bytes(Some(b"hi\n"), Some(b"yo\n"), "b.bin");

            // C1: JsonValue::as_i64 / as_u64 parity on integral floats + boundary exclusion
            let j_int_flt = json::parse("42.0")?;
            let j_neg_flt = json::parse("-5.0")?;
            let j_frac = json::parse("3.5")?;
            let j_huge = json::parse("1e30")?;
            assert_eq!(j_int_flt.as_i64(), Some(42));
            assert_eq!(j_int_flt.as_u64(), Some(42));
            assert_eq!(j_neg_flt.as_i64(), Some(-5));
            assert_eq!(j_neg_flt.as_u64(), None);
            assert_eq!(j_frac.as_i64(), None);
            assert_eq!(j_frac.as_u64(), None);
            assert_eq!(j_huge.as_i64(), None);
            assert_eq!(j_huge.as_u64(), None);

            // C1: TineJson roundtrip across integer/char/float widths (matching tine_std: u64 > i64::MAX encodes via f64)
            let nw: ((i8, u16, i128), (u128, u64, char), f32) = (
                (
                    -12i8,
                    65000u16,
                    -170_141_183_460_469_231_731_687_303_715_884_105_727i128,
                ),
                (
                    340_282_366_920_938_463_463_374_607_431_768_211_455u128,
                    (1u64 << 63) + 2048,
                    'λ',
                ),
                2.5f32,
            );
            let enc = json::to_json_string(&nw);
            let dec: ((i8, u16, i128), (u128, u64, char), f32) = json::from_json_str(&enc)?;
            assert_eq!(dec, nw);
            let huge_u64 = (i64::MAX as u64) + 123;
            let huge_dec: u64 = json::from_json_str(&json::to_json_string(&huge_u64))?;
            assert_eq!(huge_dec, (huge_u64 as f64) as u64);

            // C5: MapEntry::or_default on BTreeMap & HashMap (vacant + occupied + #[derive(Default)])
            let mut bm: BTreeMap<String, EntryItem> = BTreeMap::new();
            bm.entry("a".to_string()).or_default().count += 5;
            bm.entry("a".to_string()).or_default().tag.push_str("ok");
            assert_eq!(bm.get("a").unwrap().count, 5);
            assert_eq!(bm.get("a").unwrap().tag, "ok");

            let mut hm: HashMap<String, Vec<i64>> = HashMap::new();
            hm.entry("k".to_string()).or_default().push(11);
            hm.entry("k".to_string()).or_default().push(22);
            assert_eq!(hm.get("k").unwrap(), &vec![11, 22]);

            print!("{df_mod}||{df_create}||{df_del}||{db}");
            Ok(())
        }
    "#;
    let (out, vm) = run_entry(src, VmLimits::default(), false);
    assert_ok_unit(&vm, out);

    let exp = format!(
        "{}||{}||{}||{}",
        tine_std::diff::unified_diff_file(Some("a\nb\n"), Some("a\nc\n"), "f.txt"),
        tine_std::diff::unified_diff_file(None, Some("new\n"), "add.txt"),
        tine_std::diff::unified_diff_file(Some("old\n"), None, "del.txt"),
        tine_std::diff::unified_diff_bytes(Some(b"hi\n"), Some(b"yo\n"), "b.bin"),
    );
    assert_eq!(vm.stdout, exp);

    // C1: Task::budget_microusd > i64::MAX wire JSON check (no negative i64 wrap)
    let wire_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let t = Task::new("work").budget_microusd((i64::MAX as u64) + 99);
            let _ = cx.agents.spawn(t).await?;
            Ok(())
        }
    "#;
    let mut wvm = Vm::new(Arc::new(compile(wire_src)), false, VmLimits::default()).unwrap();
    let wout = wvm.run();
    match wout {
        VmOutcome::HostCall(req) => {
            let expected = ((i64::MAX as u64) + 99).to_string();
            let got = &req.args["budget_microusd"];
            assert_eq!(got, &JsonValue::String(expected));
        }
        other => panic!("expected HostCall, got {other:?}"),
    }
}
