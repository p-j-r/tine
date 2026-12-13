use std::collections::BTreeMap;

use tine_bc::{BcModule, FnIdx, compile_program};
use tine_check::{CheckOptions, check_source};
use tine_std::collections::{HASHER_ID, HashMap as StdHashMap, HashSet as StdHashSet};
use tine_std::json::Value as JsonValue;
use tine_vm::{
    FastPathError, FastPathHandler, FnExecMode, HeapObj, LimitKind, PathTable, Value, Vm,
    VmLimits, VmOutcome, VmSnapshotData,
};

fn compile(src: &str) -> BcModule {
    let out = check_source(
        src,
        CheckOptions {
            require_entrypoint: true,
        },
    );
    assert!(
        !out.has_errors(),
        "tine_check failed:\n{}",
        out.render("<test>")
    );
    compile_program(&out.program).expect("compile_program should succeed")
}

fn run_entry(src: &str, limits: VmLimits, allow_exec: bool) -> (VmOutcome, Vm<'static>) {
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

fn assert_ok_unit(vm: &Vm<'_>, outcome: VmOutcome) {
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
    assert!(matches!(out, VmOutcome::Panic(ref p) if p.message.contains("char boundary")), "{out:?}");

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

        let exec_err = cx.exec.run("ls", 5).await;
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
fn t7_path_table_and_fastpath_handler_dispatch() {
    struct MockFastPath {
        called: Vec<(FnIdx, Vec<JsonValue>)>,
    }
    impl FastPathHandler for MockFastPath {
        fn call_compiled(
            &mut self,
            fn_idx: FnIdx,
            args: &[JsonValue],
        ) -> Result<JsonValue, FastPathError> {
            self.called.push((fn_idx, args.to_vec()));
            let a = args[0].as_i64().unwrap();
            let b = args[1].as_i64().unwrap();
            Ok(JsonValue::Int(a * 100 + b))
        }
    }

    let src = r#"
    use tine_std::prelude::*;
    fn helper(a: i64, b: i64) -> i64 {
        a + b
    }
    pub async fn run(cx: Cx) -> Result<()> {
        let _ = cx;
        print!("{}", helper(3, 7));
        Ok(())
    }
    "#;
    let module = compile(src);
    let helper_idx = module
        .functions
        .iter()
        .find(|f| f.name == "helper")
        .expect("helper fn")
        .id;

    // 1. Default Vm mode: 3 + 7 == 10
    let mut vm_interp = Vm::new(module.clone(), false, VmLimits::default()).unwrap();
    let out_vm = vm_interp.run();
    assert_ok_unit(&vm_interp, out_vm);
    assert_eq!(vm_interp.stdout, "10");

    // 2. Switch helper to Compiled mode in PathTable: MockFastPath returns 3*100 + 7 == 307
    let mut pt = PathTable::all_vm(module.functions.len());
    pt.set_mode(helper_idx, FnExecMode::Compiled).unwrap();
    let mut handler = MockFastPath { called: Vec::new() };
    {
        let mut vm_fast = Vm::new(module, false, VmLimits::default()).unwrap();
        vm_fast.set_path_table(pt);
        vm_fast.set_fastpath_handler(&mut handler);
        let out_fast = vm_fast.run();
        assert_ok_unit(&vm_fast, out_fast);
        assert_eq!(vm_fast.stdout, "307");
    }
    assert_eq!(handler.called.len(), 1);
    assert_eq!(handler.called[0].0, helper_idx);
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
