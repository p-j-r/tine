use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use tine_bc::{
    BcModule, CodecError, FORMAT_VERSION, FnIdx, Op, Reg, compile_program,
};
use tine_check::{CheckOptions, check_source};

fn check_and_compile(src: &str, require_entrypoint: bool) -> BcModule {
    let out = check_source(
        src,
        CheckOptions {
            require_entrypoint,
            ..CheckOptions::all()
        },
    );
    assert!(
        !out.has_errors(),
        "tine_check failed:\n{}",
        out.render("<test>")
    );
    let module = compile_program(&out.program).expect("compile_program should succeed");
    verify_module_invariants(&module);
    module
}

fn verify_op_regs(op: &Op, reg_count: u16, fn_name: &str, pc: usize) {
    let check_r = |r: Reg, label: &str| {
        assert!(
            r < reg_count,
            "{fn_name} pc {pc}: register {label}={r} >= reg_count {reg_count} in {op:?}"
        );
    };
    match op {
        Op::LoadUnit { dst }
        | Op::LoadBool { dst, .. }
        | Op::LoadChar { dst, .. }
        | Op::LoadInt { dst, .. }
        | Op::LoadU128 { dst, .. }
        | Op::LoadFloat { dst, .. }
        | Op::LoadF32 { dst, .. }
        | Op::LoadStr { dst, .. }
        | Op::LoadBytes { dst, .. }
        | Op::LoadFn { dst, .. }
        | Op::LoadConst { dst, .. } => check_r(*dst, "dst"),
        Op::Move { dst, src }
        | Op::Copy { dst, src }
        | Op::CloneVal { dst, src }
        | Op::Assign { dst, src }
        | Op::BoxNew { dst, val: src }
        | Op::BoxToDyn {
            dst,
            boxed_val: src,
            ..
        }
        | Op::UnsizeRef { dst, src, .. }
        | Op::RefLocal { dst, src, .. }
        | Op::RefField { dst, base: src, .. }
        | Op::RefVariantField { dst, src, .. }
        | Op::RefBuiltinField { dst, src, .. }
        | Op::RefDeref {
            dst, ptr_reg: src, ..
        }
        | Op::DerefRead { dst, ptr_reg: src }
        | Op::ReadField { dst, base: src, .. }
        | Op::Unary { dst, src, .. }
        | Op::Cast { dst, src, .. }
        | Op::EnumDiscriminant { dst, src }
        | Op::TestBuiltinVariant {
            dst_bool: dst, src, ..
        }
        | Op::GetBuiltinField { dst, src, .. }
        | Op::TestEnumVariant {
            dst_bool: dst, src, ..
        }
        | Op::GetVariantField { dst, src, .. }
        | Op::GetTupleField { dst, src, .. }
        | Op::GetStructField { dst, src, .. }
        | Op::GetCapField { dst, src, .. }
        | Op::SliceLen {
            dst_usize: dst,
            src,
        }
        | Op::SliceGet { dst, src, .. }
        | Op::EqConst {
            dst_bool: dst, src, ..
        }
        | Op::IterNext {
            dst_opt: dst,
            iter: src,
        }
        | Op::IterNextJump {
            dst_item: dst,
            iter: src,
            ..
        } => {
            check_r(*dst, "dst");
            check_r(*src, "src");
        }
        Op::DerefWrite { ptr_reg, val } => {
            check_r(*ptr_reg, "ptr_reg");
            check_r(*val, "val");
        }
        Op::WriteField { base, val, .. } => {
            check_r(*base, "base");
            check_r(*val, "val");
        }
        Op::RefIndex { dst, base, idx, .. } | Op::ReadIndex { dst, base, idx, .. } => {
            check_r(*dst, "dst");
            check_r(*base, "base");
            check_r(*idx, "idx");
        }
        Op::WriteIndex { base, idx, val, .. } => {
            check_r(*base, "base");
            check_r(*idx, "idx");
            check_r(*val, "val");
        }
        Op::MakeTuple { dst, elems }
        | Op::MakeArray { dst, elems }
        | Op::MakeVec { dst, elems }
        | Op::MakeStruct {
            dst,
            fields: elems,
            ..
        }
        | Op::MakeEnum {
            dst,
            fields: elems,
            ..
        } => {
            check_r(*dst, "dst");
            for &r in elems {
                check_r(r, "elem");
            }
        }
        Op::MakeArrayRepeat { dst, val, .. } => {
            check_r(*dst, "dst");
            check_r(*val, "val");
        }
        Op::MakeVecRepeat { dst, val, count } => {
            check_r(*dst, "dst");
            check_r(*val, "val");
            check_r(*count, "count");
        }
        Op::MakeCapStruct { dst, fields, .. } => {
            check_r(*dst, "dst");
            for (_, r) in fields {
                check_r(*r, "field");
            }
        }
        Op::MakeBuiltinVariant { dst, fields, .. } => {
            check_r(*dst, "dst");
            for (_, r) in fields {
                check_r(*r, "field");
            }
        }
        Op::MakeRange {
            dst, start, end, ..
        } => {
            check_r(*dst, "dst");
            if let Some(s) = start {
                check_r(*s, "start");
            }
            if let Some(e) = end {
                check_r(*e, "end");
            }
        }
        Op::MakeClosure { dst, captures, .. } => {
            check_r(*dst, "dst");
            for (r, _) in captures {
                check_r(*r, "capture");
            }
        }
        Op::Binary { dst, lhs, rhs, .. } | Op::CmpVal { dst, lhs, rhs, .. } => {
            check_r(*dst, "dst");
            check_r(*lhs, "lhs");
            check_r(*rhs, "rhs");
        }
        Op::Jump(_) => {}
        Op::JumpIfFalse { cond, .. } | Op::JumpIfTrue { cond, .. } => check_r(*cond, "cond"),
        Op::Return(r) | Op::Output { text: r, .. } => check_r(*r, "reg"),
        Op::RangeContains {
            dst_bool,
            start,
            end,
            val,
            ..
        } => {
            check_r(*dst_bool, "dst_bool");
            if let Some(s) = start {
                check_r(*s, "start");
            }
            if let Some(e) = end {
                check_r(*e, "end");
            }
            check_r(*val, "val");
        }
        Op::Call { dst, args, .. } | Op::CallBuiltin { dst, args, .. } => {
            check_r(*dst, "dst");
            for &a in args {
                check_r(a, "arg");
            }
        }
        Op::CallClosure { dst, closure, args } => {
            check_r(*dst, "dst");
            check_r(*closure, "closure");
            for &a in args {
                check_r(a, "arg");
            }
        }
        Op::CallDyn { dst, dyn_obj, args, .. } => {
            check_r(*dst, "dst");
            check_r(*dyn_obj, "dyn_obj");
            for &a in args {
                check_r(a, "arg");
            }
        }
        Op::CallMethod {
            dst,
            receiver,
            args,
            ..
        } => {
            check_r(*dst, "dst");
            check_r(*receiver, "receiver");
            for &a in args {
                check_r(a, "arg");
            }
        }
        Op::CapCall {
            dst,
            receiver,
            args,
            ..
        } => {
            check_r(*dst, "dst");
            if let Some(r) = receiver {
                check_r(*r, "receiver");
            }
            for &a in args {
                check_r(a, "arg");
            }
        }
        Op::Format { dst, args, .. } => {
            check_r(*dst, "dst");
            for (r, _) in args {
                check_r(*r, "fmt_arg");
            }
        }
        Op::AssertEqFail {
            left,
            right,
            custom_msg,
            ..
        } => {
            check_r(*left, "left");
            check_r(*right, "right");
            if let Some(m) = custom_msg {
                check_r(*m, "custom_msg");
            }
        }
        Op::Panic { msg, .. } => {
            if let Some(m) = msg {
                check_r(*m, "msg");
            }
        }
        Op::IterMake { dst, src, extra, .. } => {
            check_r(*dst, "dst");
            check_r(*src, "src");
            if let Some(ex) = extra {
                check_r(*ex, "extra");
            }
        }
        Op::IterAdapt { dst, iter, arg, .. } => {
            check_r(*dst, "dst");
            check_r(*iter, "iter");
            if let Some(a) = arg {
                check_r(*a, "arg");
            }
        }
        Op::DropVal { src } => check_r(*src, "src"),
        Op::ClearMoved { base, dyn_idx, .. } => {
            check_r(*base, "base");
            if let Some(d) = dyn_idx {
                check_r(*d, "dyn_idx");
            }
        }
        Op::MakeFuture {
            dst,
            captures,
            args,
            ..
        } => {
            check_r(*dst, "dst");
            for (r, _) in captures {
                check_r(*r, "capture");
            }
            for r in args {
                check_r(*r, "arg");
            }
        }
        Op::MakeCapFuture {
            dst,
            receiver,
            args,
            ..
        } => {
            check_r(*dst, "dst");
            if let Some(rv) = receiver {
                check_r(*rv, "receiver");
            }
            for r in args {
                check_r(*r, "arg");
            }
        }
        Op::AwaitFuture { dst, future } => {
            check_r(*dst, "dst");
            check_r(*future, "future");
        }
        Op::JoinFutures { dst, items, .. } => {
            check_r(*dst, "dst");
            check_r(*items, "items");
        }
    }
}

fn verify_module_invariants(module: &BcModule) {
    assert_eq!(module.format_version, FORMAT_VERSION);
    if let Some(entry) = module.entry_fn {
        assert!((entry as usize) < module.functions.len());
    }
    for (i, c) in module.consts.iter().enumerate() {
        assert!(
            (c.init_fn as usize) < module.functions.len(),
            "const {i} init_fn out of bounds"
        );
    }
    for (i, vt) in module.vtables.iter().enumerate() {
        assert!(
            (vt.trait_id as usize) < module.traits.len(),
            "vtable {i} trait_id out of bounds"
        );
        for &m in &vt.methods {
            assert!(
                (m as usize) < module.functions.len(),
                "vtable {i} method fn_idx out of bounds"
            );
        }
    }
    for (idx, f) in module.functions.iter().enumerate() {
        assert_eq!(f.id, idx as FnIdx);
        assert_eq!(
            f.code.len(),
            f.spans.len(),
            "fn {} opcode/span 1:1 mismatch",
            f.name
        );
        assert!(f.param_tys.len() == f.param_count as usize);
        let mut seen_callees = BTreeSet::new();
        for &c in &f.callees {
            assert!((c as usize) < module.functions.len());
            assert!(seen_callees.insert(c), "duplicate callee in {}", f.name);
        }

        for (pc, op) in f.code.iter().enumerate() {
            verify_op_regs(op, f.reg_count, &f.name, pc);
            match op {
                Op::Jump(target)
                | Op::JumpIfFalse { target, .. }
                | Op::JumpIfTrue { target, .. } => {
                    assert!(
                        (*target as usize) < f.code.len(),
                        "fn {} pc {pc}: jump target {target} >= code len {}",
                        f.name,
                        f.code.len()
                    );
                }
                Op::LoadStr { pool_idx, .. } => {
                    assert!((*pool_idx as usize) < module.strings.len());
                }
                Op::LoadBytes { pool_idx, .. } => {
                    assert!((*pool_idx as usize) < module.bytes_pool.len());
                }
                Op::LoadConst { const_idx, .. } => {
                    assert!((*const_idx as usize) < module.consts.len());
                }
                Op::LoadFn { fn_idx, .. }
                | Op::Call { fn_idx, .. }
                | Op::MakeClosure { fn_idx, .. } => {
                    assert!((*fn_idx as usize) < module.functions.len());
                }
                Op::MakeStruct { struct_id, .. } => {
                    assert!((*struct_id as usize) < module.structs.len());
                }
                Op::MakeEnum {
                    enum_id,
                    variant_idx,
                    ..
                } => {
                    let en = &module.enums[*enum_id as usize];
                    assert!(*variant_idx < en.variants.len());
                }
                Op::BoxToDyn { vtable_id, .. } => {
                    assert!((*vtable_id as usize) < module.vtables.len());
                }
                _ => {}
            }
        }
    }
}

fn verify_codec_roundtrip_and_hash(module: &BcModule) {
    let encoded = module.encode();
    assert_eq!(&encoded[..4], b"TBC1");
    let decoded = BcModule::decode(&encoded).expect("decode should succeed");
    assert_eq!(&decoded, module);

    let hash1 = module.blake3_hash();
    let hash2 = decoded.blake3_hash();
    assert_eq!(hash1, hash2);
    assert!(hash1.starts_with("blake3:"));
    assert_eq!(hash1.len(), "blake3:".len() + 64);
    assert!(hash1["blake3:".len()..].chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
}

#[test]
fn compile_and_roundtrip_all_55_fixtures() {
    let fixtures_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("fixtures");

    let mut solution_paths = Vec::new();
    for entry in fs::read_dir(&fixtures_dir).expect("read fixtures dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            let sol = path.join("solution.rs");
            if sol.exists() {
                solution_paths.push(sol);
            }
        }
    }
    solution_paths.sort();
    assert_eq!(
        solution_paths.len(),
        55,
        "expected exactly 55 fixture solution.rs files"
    );

    for sol_path in solution_paths {
        let src = fs::read_to_string(&sol_path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", sol_path.display()));
        let module1 = check_and_compile(&src, true);
        let module2 = check_and_compile(&src, true);
        assert_eq!(
            module1.blake3_hash(),
            module2.blake3_hash(),
            "non-deterministic hash for {}",
            sol_path.display()
        );
        verify_codec_roundtrip_and_hash(&module1);
    }
}

#[test]
fn compile_closures_and_captures() {
    let src = r#"
        use tine_std::prelude::*;

        fn apply_once(f: fn(i32) -> i32, x: i32) -> i32 {
            f(x)
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let mut sum = 0i32;
            let base = 10i32;
            let mut add = |delta: i32| {
                sum += delta + base;
            };
            add(5);
            add(7);

            let factor = 3i32;
            let scaled = move |n: i32| -> i32 {
                let inner = |k: i32| k * factor;
                inner(n) + 1
            };
            let v1 = scaled(4);

            let fn_res = apply_once(|x| x + 2, v1);
            println!("sum={sum} fn_res={fn_res}");
            let _ = cx.clock.now().await?;
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    assert!(module.functions.iter().any(|f| f.is_closure));
    assert!(module.functions.iter().any(|f| {
        f.code
            .iter()
            .any(|op| matches!(op, Op::MakeClosure { .. }))
    }));
    verify_codec_roundtrip_and_hash(&module);
}

#[test]
fn compile_all_iterator_adapters_and_consumers() {
    let src = r#"
        use tine_std::prelude::*;

        fn double(x: i32) -> i32 {
            x * 2
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let nums = vec![1i32, 2, 3, 4, 5, 6];
            let extra = vec![7i32, 8];

            let mapped: Vec<i32> = nums
                .iter()
                .copied()
                .map(double)
                .filter(|x| *x > 4)
                .enumerate()
                .map(|(i, v)| v + (i as i32))
                .take(4)
                .skip(1)
                .collect();

            let cloned_vals: Vec<i32> = nums.iter().cloned().rev().collect();
            let filtered_map: Vec<i32> = nums
                .iter()
                .filter_map(|x| if *x % 2 == 0 { Some(*x * 10) } else { None })
                .collect();
            let flat_mapped: Vec<i32> = vec![1i32, 2]
                .into_iter()
                .flat_map(|n| vec![n, n + 10])
                .collect();
            let flattened: Vec<i32> = vec![vec![1i32, 2], vec![3i32]].into_iter().flatten().collect();
            let zipped: Vec<(i32, i32)> = nums.iter().copied().zip(extra.clone()).collect();
            let chained: Vec<i32> = nums.iter().copied().chain(extra).collect();
            let inspected: Vec<i32> = nums.iter().copied().inspect(|_x| {}).collect();

            let mut peek_it = nums.iter().copied().peekable();
            let peeked = peek_it.peek().copied();
            let nexted = peek_it.next();

            let folded = mapped.iter().copied().fold(0i32, |acc, x| acc + x);
            let summed: i32 = mapped.iter().copied().sum();
            let cnt = cloned_vals.iter().count();
            let has_even = filtered_map.iter().copied().any(|x| x == 20);
            let all_pos = flat_mapped.iter().copied().all(|x| x > 0);
            let found = flattened.iter().copied().find(|x| *x == 2);
            let pos = chained.iter().copied().position(|x| x == 7);
            let mn = inspected.iter().copied().min();
            let mx = inspected.iter().copied().max();
            let mn_key = zipped.iter().copied().min_by_key(|p| p.1);
            let mx_key = zipped.iter().copied().max_by_key(|p| p.0);

            let parsed: Result<Vec<i32>> = vec!["1", "2", "3"]
                .into_iter()
                .map(|s| s.parse::<i32>())
                .collect();
            let parsed_ok = parsed?;

            let mut map_collected: BTreeMap<String, i32> = vec![("a".to_string(), 1i32)]
                .into_iter()
                .collect();
            let set_collected: BTreeSet<i32> = vec![1i32, 2, 1].into_iter().collect();
            let joined: String = vec!["a", "b"].into_iter().collect();

            let mut total = 0i32;
            for v in &parsed_ok {
                total += *v;
            }

            map_collected.insert(joined, total + folded + summed);
            println!(
                "{cnt} {has_even} {all_pos} {peeked:?} {nexted:?} {found:?} {pos:?} {mn:?} {mx:?} {mn_key:?} {mx_key:?} {} {}",
                map_collected.len(),
                set_collected.len()
            );
            let _ = cx.clock.now().await?;
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    let has_iter_next = module
        .functions
        .iter()
        .any(|f| f.code.iter().any(|op| matches!(op, Op::IterNext { .. })));
    let has_iter_next_jump = module.functions.iter().any(|f| {
        f.code
            .iter()
            .any(|op| matches!(op, Op::IterNextJump { .. }))
    });
    let has_iter_make = module
        .functions
        .iter()
        .any(|f| f.code.iter().any(|op| matches!(op, Op::IterMake { .. })));
    let has_iter_adapt = module
        .functions
        .iter()
        .any(|f| f.code.iter().any(|op| matches!(op, Op::IterAdapt { .. })));
    assert!(has_iter_next);
    assert!(has_iter_next_jump);
    assert!(has_iter_make);
    assert!(has_iter_adapt);
    verify_codec_roundtrip_and_hash(&module);
}

#[test]
fn compile_match_guards_or_patterns_at_patterns_and_control_flow() {
    let src = r#"
        use tine_std::prelude::*;

        #[derive(Clone, Debug, PartialEq)]
        enum Msg {
            Pair(i32, i32),
            Single(i32),
            Named { x: i32, y: i32 },
            Empty,
        }

        fn classify(m: Msg, slice: &[i32]) -> i32 {
            let val = match m {
                Msg::Pair(x, y) | Msg::Named { x, y } if x > y => x - y,
                bound @ Msg::Single(1..=10) => match bound {
                    Msg::Single(n) => n * 2,
                    _ => 0,
                },
                Msg::Pair(a, b) => a + b,
                Msg::Named { x, .. } => x,
                Msg::Single(n) => n,
                Msg::Empty => 0,
            };

            let slice_val = match slice {
                [] => 0,
                [only] => *only,
                [first, .., last] => *first + *last,
                _ => -1,
            };

            let blk = 'outer: {
                let mut i = 0i32;
                let loop_res = 'inner: loop {
                    i += 1;
                    if i == 2 {
                        continue 'inner;
                    }
                    if i == 4 {
                        break 'outer i * 10;
                    }
                    if i > 10 {
                        break 'inner i;
                    }
                };
                loop_res
            };

            let mut opt = Some(val);
            while let Some(v) = opt {
                if v > 0 {
                    opt = None;
                } else {
                    break;
                }
            }

            let Some(extracted) = Some(blk) else {
                return -1;
            };

            extracted + slice_val
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let arr = [1i32, 2, 3, 4];
            let r1 = classify(Msg::Pair(10, 3), &arr);
            let r2 = classify(Msg::Named { x: 5, y: 8 }, &arr[..1]);
            let r3 = classify(Msg::Single(4), &[]);
            println!("{r1} {r2} {r3}");
            let _ = cx.clock.now().await?;
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    verify_codec_roundtrip_and_hash(&module);
}

#[test]
fn compile_mut_places_struct_rest_consts_and_dyn_trait() {
    let src = r#"
        use tine_std::prelude::*;

        const LIMIT: i32 = 100;
        const PAIR: (i32, i32) = (1, LIMIT + 2);

        trait Scorer {
            fn score(&self, x: i32) -> i32;
        }

        #[derive(Clone, Default)]
        struct Config {
            base: i32,
            scale: i32,
            tag: String,
        }

        impl Scorer for Config {
            fn score(&self, x: i32) -> i32 {
                self.base + x * self.scale
            }
        }

        fn bump(r: &mut i32) {
            *r += 1;
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let cfg1 = Config {
                base: 5,
                scale: 2,
                tag: "v1".to_string(),
            };
            let mut cfg2 = Config {
                base: 10,
                ..cfg1
            };
            bump(&mut cfg2.base);

            let mut grid = vec![vec![1i32, 2], vec![3, 4]];
            grid[0][1] += PAIR.1;
            let cell_ref = &mut grid[1][0];
            *cell_ref = 99;

            let mut s = "hello".to_string();
            s += " world";

            let boxed: Box<dyn Scorer> = Box::new(cfg2);
            let sc = boxed.score(grid[0][1]);
            println!("{s} sc={sc}");
            let _ = cx.clock.now().await?;
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    assert_eq!(module.consts.len(), 2);
    assert_eq!(module.vtables.len(), 1);
    assert!(module.functions.iter().any(|f| {
        f.code
            .iter()
            .any(|op| matches!(op, Op::BoxToDyn { .. }))
    }));
    assert!(module.functions.iter().any(|f| {
        f.code
            .iter()
            .any(|op| matches!(op, Op::CallDyn { .. }))
    }));
    assert!(module.functions.iter().any(|f| {
        f.code
            .iter()
            .any(|op| matches!(op, Op::LoadConst { .. }))
    }));
    verify_codec_roundtrip_and_hash(&module);
}

#[test]
fn compile_all_14_builtin_macros() {
    let src = r#"
        use tine_std::prelude::*;

        fn helper_panic(kind: i32) {
            if kind == 1 {
                panic!("boom {}", kind);
            } else if kind == 2 {
                unreachable!("not reachable: {kind}");
            } else if kind == 3 {
                todo!("not implemented yet");
            }
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let x = 42i32;
            let v1 = vec![1i32, 2, 3];
            let v2 = vec![0i32; 4];
            let s = format!("x={x} len={}", v1.len());
            let mut buf = String::new();
            write!(&mut buf, "a={}", v2[0])?;
            writeln!(&mut buf, " b={s}")?;

            print!("inline ");
            println!("out: {buf}");
            eprintln!("err: {}", v1[0]);

            assert!(x == 42, "x was {x}");
            assert_eq!(v1[0], 1);
            assert_ne!(v1[0], 2, "must differ");
            let is_match = matches!(Some(x), Some(n) if n > 10);
            assert!(is_match);

            helper_panic(0);
            let _ = cx.clock.now().await?;
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    verify_codec_roundtrip_and_hash(&module);
}

#[test]
fn decode_rejects_corrupt_truncated_and_oom_inputs_without_panic() {
    let src = r#"
        use tine_std::prelude::*;

        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx.clock.now().await?;
            println!("hi");
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    let valid = module.encode();

    // Empty / bad magic / bad version
    assert_eq!(BcModule::decode(&[]), Err(CodecError::UnexpectedEof));
    assert_eq!(BcModule::decode(b"NOPE"), Err(CodecError::InvalidMagic));

    let mut bad_ver = valid.clone();
    bad_ver[4] = 0x00;
    bad_ver[5] = 0x63;
    assert_eq!(
        BcModule::decode(&bad_ver),
        Err(CodecError::UnsupportedVersion(99))
    );

    // Every single truncation prefix must return Err cleanly
    for cut in 0..valid.len() {
        let res = BcModule::decode(&valid[..cut]);
        assert!(res.is_err(), "truncated length {cut} unexpectedly decoded");
    }

    // Trailing bytes rejected
    let mut trailing = valid.clone();
    trailing.push(0xAA);
    assert_eq!(BcModule::decode(&trailing), Err(CodecError::TrailingBytes(1)));

    // Adversarial u32::MAX / huge pre-allocation lengths rejected safely without OOM
    let mut oom_strings = b"TBC1\x00\x01\x00".to_vec();
    oom_strings.extend_from_slice(&u32::MAX.to_be_bytes());
    assert!(BcModule::decode(&oom_strings).is_err());

    let mut oom_string_len = b"TBC1\x00\x01\x00".to_vec();
    oom_string_len.extend_from_slice(&1u32.to_be_bytes());
    oom_string_len.extend_from_slice(&0x7FFF_FFFFu32.to_be_bytes());
    assert_eq!(BcModule::decode(&oom_string_len), Err(CodecError::UnexpectedEof));

    // Invalid UTF-8 in string pool
    let mut bad_utf8 = b"TBC1\x00\x01\x00".to_vec();
    bad_utf8.extend_from_slice(&1u32.to_be_bytes()); // 1 string
    bad_utf8.extend_from_slice(&2u32.to_be_bytes()); // 2 bytes
    bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
    assert_eq!(BcModule::decode(&bad_utf8), Err(CodecError::InvalidUtf8));

    // Invalid tag values
    let mut bad_opt = b"TBC1\x00\x01\x09".to_vec();
    bad_opt.extend_from_slice(&[0u8; 32]);
    assert_eq!(
        BcModule::decode(&bad_opt),
        Err(CodecError::InvalidTag {
            kind: "Option",
            tag: 9
        })
    );

    // Invalid UTF-16 surrogate char codepoint in LoadChar
    let mut bad_char = b"TBC1\x00\x01\x00".to_vec();
    for _ in 0..7 {
        bad_char.extend_from_slice(&0u32.to_be_bytes()); // strings..consts empty
    }
    bad_char.extend_from_slice(&1u32.to_be_bytes()); // 1 function
    bad_char.extend_from_slice(&0u32.to_be_bytes()); // id
    bad_char.extend_from_slice(&1u32.to_be_bytes()); // name len = 1
    bad_char.push(b'f');
    bad_char.push(0); // is_closure
    bad_char.push(0); // is_async
    bad_char.extend_from_slice(&0u16.to_be_bytes()); // param_count
    bad_char.extend_from_slice(&0u16.to_be_bytes()); // capture_count
    bad_char.extend_from_slice(&1u16.to_be_bytes()); // reg_count
    bad_char.extend_from_slice(&0u32.to_be_bytes()); // param_tys empty
    bad_char.push(9); // CheckedTy::Unit
    bad_char.extend_from_slice(&0u32.to_be_bytes()); // callees empty
    bad_char.extend_from_slice(&0u32.to_be_bytes()); // span start
    bad_char.extend_from_slice(&0u32.to_be_bytes()); // span end
    bad_char.extend_from_slice(&1u32.to_be_bytes()); // 1 op
    bad_char.push(2); // Op::LoadChar
    bad_char.extend_from_slice(&0u16.to_be_bytes()); // dst
    bad_char.extend_from_slice(&0xD800u32.to_be_bytes()); // surrogate char
    bad_char.extend_from_slice(&1u32.to_be_bytes()); // 1 span
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(BcModule::decode(&bad_char), Err(CodecError::InvalidChar(0xD800)));

    // Mismatched span count rejected cleanly
    let mut bad_spans = b"TBC1\x00\x01\x00".to_vec();
    for _ in 0..7 {
        bad_spans.extend_from_slice(&0u32.to_be_bytes());
    }
    bad_spans.extend_from_slice(&1u32.to_be_bytes()); // 1 function
    bad_spans.extend_from_slice(&0u32.to_be_bytes()); // id
    bad_spans.extend_from_slice(&1u32.to_be_bytes()); // name len = 1
    bad_spans.push(b'f');
    bad_spans.push(0);
    bad_spans.push(0);
    bad_spans.extend_from_slice(&0u16.to_be_bytes());
    bad_spans.extend_from_slice(&0u16.to_be_bytes());
    bad_spans.extend_from_slice(&1u16.to_be_bytes());
    bad_spans.extend_from_slice(&0u32.to_be_bytes());
    bad_spans.push(9);
    bad_spans.extend_from_slice(&0u32.to_be_bytes());
    bad_spans.extend_from_slice(&0u32.to_be_bytes());
    bad_spans.extend_from_slice(&0u32.to_be_bytes());
    bad_spans.extend_from_slice(&1u32.to_be_bytes()); // 1 op
    bad_spans.push(0); // Op::LoadUnit
    bad_spans.extend_from_slice(&0u16.to_be_bytes());
    bad_spans.extend_from_slice(&0u32.to_be_bytes()); // 0 spans!
    assert_eq!(
        BcModule::decode(&bad_spans),
        Err(CodecError::MismatchedSpanCount {
            code_len: 1,
            spans_len: 0
        })
    );
}

#[test]
fn compile_higher_order_builtins_refs_casts_and_edge_cases() {
    let src = r#"
        use tine_std::prelude::*;
        use tine_std::diff::DiffTag;

        #[derive(Clone, Copy, PartialEq)]
        enum Color {
            Red = 1,
            Green = 2,
            Blue = 4,
        }

        struct Wrapper(i32);
        struct UnitMarker;

        #[derive(Clone)]
        enum Choice {
            Left(i32),
            Right(i32),
        }

        fn opt_helper(x: Option<i32>) -> Option<i32> {
            let v = x?;
            Some(v + 1)
        }

        fn err_conv(fail: bool) -> Result<i32> {
            let r: std::result::Result<i32, String> = if fail {
                Err("bad".to_string())
            } else {
                Ok(7)
            };
            let v = r?;
            Ok(v)
        }

        pub async fn run(cx: Cx) -> Result<()> {
            let _marker = UnitMarker;
            let wrappers: Vec<Wrapper> = vec![1i32, 2, 3].into_iter().map(Wrapper).collect();
            let js_vals: Vec<JsonValue> = vec!["a".to_string(), "b".to_string()]
                .into_iter()
                .map(JsonValue::String)
                .collect();

            let mut v = vec![1i32, 2, 3, 4, 5];
            v.retain(|x| *x % 2 == 1);
            v.extend(vec![6i32, 7]);

            let mut m: BTreeMap<String, i32> = BTreeMap::new();
            m.entry("k".to_string()).or_default();
            m.extend(vec![("x".to_string(), 9i32)]);

            let o1 = Some(10i32)
                .map(|a| a + 1)
                .and_then(|a| Some(a * 2))
                .filter(|a| *a > 10)
                .or_else(|| Some(0))
                .ok_or_else(|| TineError::Custom("missing".to_string()))?;
            let o2 = opt_helper(Some(5)).unwrap_or_else(|| 0);
            let o3 = opt_helper(None).unwrap_or_default();
            let b_opt = (o1 > 0).then(|| 11i32).unwrap_or(0);
            let ord = 1i32.cmp(&1i32).then_with(|| 2i32.cmp(&3i32));

            let r_ok = err_conv(false)
                .map(|x| x + 1)
                .map_err(|e| e)
                .and_then(|x| Ok(x * 2))
                .unwrap_or_else(|_| 0);
            let r_def: i32 = err_conv(true).unwrap_or_default();

            // `Or` pattern with bindings + guard + `ref` / `ref mut` / `&(ref a, b)`
            let c = Choice::Right(15);
            let picked = match c {
                Choice::Left(n) | Choice::Right(n) if n > 10 => n,
                Choice::Left(n) | Choice::Right(n) => n + 1,
            };
            let mut opt_vec = Some(vec![1i32, 2]);
            match opt_vec {
                Some(ref mut vec_ref) => vec_ref.push(3),
                None => {}
            }
            let pair = ("hello".to_string(), 99i32);
            let (pa_len, pb) = match &pair {
                &(ref a, b) => (a.len(), b),
            };
            let ref _ref_to_ref = &pb;

            // Casts, literals, floats, byte strings, unit enum & DiffTag casts
            let _c_code = Color::Blue as i32;
            let _d_code = DiffTag::Insert as usize;
            let _ch_code = '🦀' as u32;
            let _b_ch = b'A' as char;
            let _bytes = b"raw\x00\xff";
            let _nan = f64::NAN;
            let _neg_zero = -0.0f64;
            let _arr = [0u8; 4];

            // Grant pattern matching
            let _fcap = cx.repo.file("README.md").await?.read_only();
            let g = Grant::File {
                capability: "repo".to_string(),
                path: "README.md".to_string(),
                writable: false,
            };
            let g_ok = match &g {
                Grant::Dir { writable, .. }
                | Grant::File { writable, .. }
                | Grant::Vc { writable, .. } => !*writable,
            };

            println!(
                "{} {} {o2} {o3} {b_opt} {ord:?} {r_ok} {r_def} {picked} {pa_len} {g_ok} {} {}",
                wrappers.len(),
                js_vals.len(),
                v.len(),
                m.len()
            );
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    assert!(module.functions.iter().any(|f| {
        f.code
            .iter()
            .any(|op| matches!(op, Op::EnumDiscriminant { .. }))
    }));
    assert!(module.functions.iter().any(|f| {
        f.code.iter().any(|op| matches!(op, Op::LoadBytes { .. }))
    }));
    verify_codec_roundtrip_and_hash(&module);
}

#[test]
fn compile_integer_range_loops_without_iter_make_or_iter_next() {
    let range_only_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let mut sum = 0u64;
            for i in 0u64..100 {
                if i == 10 { continue; }
                sum += i;
                if i == 50 { break; }
            }
            for j in 0u8..=u8::MAX {
                sum += j as u64;
            }
            println!("{sum}");
            Ok(())
        }
    "#;
    let range_mod = check_and_compile(range_only_src, true);
    let run_fn = range_mod
        .functions
        .iter()
        .find(|f| f.name == "run")
        .expect("run fn");
    assert!(!run_fn.code.iter().any(|op| matches!(
        op,
        Op::IterMake {
            kind: tine_check::hir::IterKind::Range | tine_check::hir::IterKind::RangeInclusive,
            ..
        } | Op::IterNext { .. }
            | Op::IterNextJump { .. }
    )));
    verify_codec_roundtrip_and_hash(&range_mod);

    let iter_src = r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let xs = vec![1i32, 2, 3];
            let mut sum = 0i32;
            for x in xs {
                sum += x;
            }
            let mut it = [4i32, 5].into_iter();
            let first = it.next();
            println!("{sum} {first:?}");
            Ok(())
        }
    "#;
    let iter_mod = check_and_compile(iter_src, true);
    let iter_run = iter_mod
        .functions
        .iter()
        .find(|f| f.name == "run")
        .expect("run fn");
    assert!(
        iter_run
            .code
            .iter()
            .any(|op| matches!(op, Op::IterNextJump { .. }))
    );
    assert!(
        iter_run
            .code
            .iter()
            .any(|op| matches!(op, Op::IterNext { .. }))
    );
    verify_codec_roundtrip_and_hash(&iter_mod);
}

#[test]
fn decode_checked_ty_enforces_depth_limit() {
    let build_nested_vec_module = |depth: usize| -> Vec<u8> {
        let mut buf = b"TBC1\x00\x01\x00".to_vec();
        for _ in 0..7 {
            buf.extend_from_slice(&0u32.to_be_bytes()); // strings..consts empty
        }
        buf.extend_from_slice(&1u32.to_be_bytes()); // 1 function
        buf.extend_from_slice(&0u32.to_be_bytes()); // id
        buf.extend_from_slice(&1u32.to_be_bytes()); // name len
        buf.push(b'f');
        buf.push(0); // is_closure
        buf.push(0); // is_async
        buf.extend_from_slice(&0u16.to_be_bytes()); // param_count
        buf.extend_from_slice(&0u16.to_be_bytes()); // capture_count
        buf.extend_from_slice(&1u16.to_be_bytes()); // reg_count
        buf.extend_from_slice(&0u32.to_be_bytes()); // param_tys empty
        // Deeply nested CheckedTy::Vec(CheckedTy::Vec(... CheckedTy::Unit))
        buf.extend(std::iter::repeat_n(17u8, depth)); // CheckedTy::Vec tag
        buf.push(9); // CheckedTy::Unit
        buf.extend_from_slice(&0u32.to_be_bytes()); // callees empty
        buf.extend_from_slice(&0u32.to_be_bytes()); // span start
        buf.extend_from_slice(&0u32.to_be_bytes()); // span end
        buf.extend_from_slice(&0u32.to_be_bytes()); // code empty
        buf.extend_from_slice(&0u32.to_be_bytes()); // spans empty
        buf
    };

    let shallow = build_nested_vec_module(256);
    assert!(BcModule::decode(&shallow).is_ok());

    let too_deep = build_nested_vec_module(257);
    assert_eq!(
        BcModule::decode(&too_deep),
        Err(CodecError::DepthLimitExceeded("CheckedTy"))
    );
}

#[test]
fn compile_wave3_fnonce_closure_field_and_result_collect_hygiene() {
    let src = r#"
        use tine_std::prelude::*;
        use std::rc::Rc;
        use std::cell::RefCell;

        fn consume_closure<F: FnOnce() -> i64>(f: F) -> i64 {
            f()
        }
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx;
            let s = Rc::new(RefCell::new(1i32));
            let c = move || {
                let _ = &s;
                7i64
            };
            let _x = c();
            let b = Box::new((Rc::new(RefCell::new(1i32)), Rc::new(RefCell::new(2i32))));
            let moved = (*b).0;
            println!("{} {} {}", moved.borrow(), (*b).1.borrow(), consume_closure(|| 1));
            let res: Result<Vec<Rc<RefCell<i32>>>> = vec![
                Ok(Rc::new(RefCell::new(3i32))),
                Err(TineError::Other("e".to_string())),
            ]
                .into_iter()
                .collect();
            println!("{}", res.is_err());
            Ok(())
        }
    "#;
    let module = check_and_compile(src, true);
    let run_fn = module
        .functions
        .iter()
        .find(|f| f.name == "run")
        .expect("run fn");
    assert!(
        run_fn
            .code
            .iter()
            .any(|op| matches!(op, Op::ClearMoved { .. })),
        "expected ClearMoved for (*b).0 and partial moves"
    );
    assert!(
        run_fn
            .code
            .iter()
            .any(|op| matches!(op, Op::DropVal { .. })),
        "expected DropVal cleanup for FnOnce closure / collect Result Err"
    );
    verify_codec_roundtrip_and_hash(&module);
}
