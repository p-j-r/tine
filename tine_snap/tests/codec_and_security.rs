use std::collections::BTreeMap;

use tine_bc::{BcModule, ScalarTy, compile_program};
use tine_check::hir::CapTyKind;
use tine_check::{CheckOptions, check_source};
use tine_std::collections::{HASHER_ID, HashMap as DetHashMap};
use tine_std::json::Value as JsonValue;
use tine_vm::caps::{CapEntry, CapTable, PendingHostCall, PendingHostCallKind};
use tine_vm::error::{FnFuelStats, HostCallRequest, VmError, VmLimits, VmOutcome};
use tine_vm::snapshot::{FnExecMode, PathTable};
use tine_vm::format_and_traits::MutSliceTarget;
use tine_vm::heap::{
    ClosureCapture, CompiledRegex, FutureState, GrantVal, HeapObj, HeapSlot, JsonRepr, MeteredHeap,
};
use tine_vm::iter::{
    IterEvalState, IterFinishTarget, IterFrame, IterFramePhase, IterNode, MapIntoKind, MapIterKind,
    SliceRootKind, StrPat, StrSliceRef,
};
use tine_vm::value::{
    CapId, DiffTagVal, HeapId, OrderingVal, Place, PlaceRoot, Projection, Value, ValueKey,
};
use tine_vm::vm::{
    CallFrame, JoinEvalState, ReturnTarget, SortByPhase, SortByState, SortKeyState, Vm,
};
use tine_vm::VmSnapshotData;

use tine_snap::{
    LATEST_VERSION, MAGIC, SnapError, VERSION_V1, VERSION_V2, VERSION_V3, decode_and_migrate,
    decode_latest, encode_v1, encode_v2, encode_v3, inspect, migrate_to_latest, restore_vm,
    sign_snapshot, snapshot_vm, verify_snapshot,
};

fn compile_tine(src: &str) -> BcModule {
    let check_out = check_source(
        src,
        CheckOptions {
            require_entrypoint: true,
            ..CheckOptions::all()
        },
    );
    assert!(
        !check_out.has_errors(),
        "tine_check failed:\n{}",
        check_out.render("<test>")
    );
    compile_program(&check_out.program).expect("compile_program should succeed")
}

fn with_valid_blake3_trailer(payload_with_header: Vec<u8>) -> Vec<u8> {
    let mut out = payload_with_header;
    let hash = blake3::hash(&out);
    out.extend_from_slice(hash.as_bytes());
    out
}

fn minimal_valid_snapshot() -> (BcModule, Vec<u8>) {
    let module = compile_tine(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx.clock.now().await?;
            Ok(())
        }
        "#,
    );
    let mut vm = Vm::new(module.clone(), false, VmLimits::default()).expect("Vm::new");
    assert!(matches!(vm.run(), VmOutcome::HostCall(_)));
    let bytes = snapshot_vm(&vm).expect("snapshot_vm");
    (module, bytes)
}

#[test]
fn security_mismatch_and_corruption_rejections() {
    let (module, valid_bytes) = minimal_valid_snapshot();

    // 1. Wrong bytecode hash (restore against a different module)
    let other_module = compile_tine(
        r#"
        use tine_std::prelude::*;
        pub async fn run(cx: Cx) -> Result<()> {
            let _ = cx.rand.u64().await?;
            Ok(())
        }
        "#,
    );
    let err = restore_vm(&valid_bytes, other_module).err().unwrap();
    assert!(matches!(err, SnapError::Vm(VmError::SnapshotMismatch(_))));

    // 2. Wrong hasher_id
    let mut wrong_hasher = decode_latest(&valid_bytes).unwrap();
    wrong_hasher.hasher_id = "siphash-unknown".to_string();
    let wrong_hasher_bytes = encode_v3(&wrong_hasher).unwrap();
    let err = restore_vm(&wrong_hasher_bytes, module.clone()).err().unwrap();
    assert!(matches!(err, SnapError::Vm(VmError::SnapshotMismatch(_))));

    // 3. Wrong magic
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_latest(&bad_magic), Err(SnapError::InvalidMagic));
    assert_eq!(inspect(&bad_magic), Err(SnapError::InvalidMagic));
    assert_eq!(
        migrate_to_latest(&bad_magic, module.functions.len()),
        Err(SnapError::InvalidMagic)
    );

    // 4. Wrong / unsupported version (0, 4, 99)
    for bad_v in [0u16, 4u16, 99u16] {
        let mut bad_ver = valid_bytes.clone();
        bad_ver[4..6].copy_from_slice(&bad_v.to_be_bytes());
        assert_eq!(
            decode_latest(&bad_ver),
            Err(SnapError::UnsupportedVersion(bad_v))
        );
        assert_eq!(
            decode_and_migrate(&bad_ver, 1),
            Err(SnapError::UnsupportedVersion(bad_v))
        );
        assert_eq!(inspect(&bad_ver), Err(SnapError::UnsupportedVersion(bad_v)));
        assert_eq!(
            migrate_to_latest(&bad_ver, 1),
            Err(SnapError::UnsupportedVersion(bad_v))
        );
    }

    // 5. Truncated bytes at multiple boundaries
    for cut in [0usize, 1, 3, 4, 5, 6, 15, 37, valid_bytes.len() - 1, valid_bytes.len() / 2] {
        let truncated = &valid_bytes[..cut];
        assert!(
            decode_latest(truncated).is_err(),
            "truncated({cut}) must fail"
        );
        assert!(inspect(truncated).is_err(), "inspect truncated({cut}) must fail");
    }

    // 6. Corrupted BLAKE3 trailer (last byte flipped) and corrupted payload byte
    let mut bad_trailer = valid_bytes.clone();
    let last = bad_trailer.len() - 1;
    bad_trailer[last] ^= 0x01;
    assert_eq!(decode_latest(&bad_trailer), Err(SnapError::ChecksumMismatch));
    assert_eq!(inspect(&bad_trailer), Err(SnapError::ChecksumMismatch));

    let mut bad_payload = valid_bytes.clone();
    bad_payload[16] ^= 0x80;
    assert_eq!(decode_latest(&bad_payload), Err(SnapError::ChecksumMismatch));

    // 7. Trailing bytes inside authenticated payload
    let mut with_trailing = valid_bytes[..valid_bytes.len() - 32].to_vec();
    with_trailing.extend_from_slice(&[0xDE, 0xAD]);
    let with_trailing = with_valid_blake3_trailer(with_trailing);
    assert_eq!(
        decode_latest(&with_trailing),
        Err(SnapError::TrailingBytes(2))
    );

    // 8. HMAC authentication: invalid tags & tampered bytes with original tag
    let secret = b"host-brain-secret-key";
    let tag = sign_snapshot(secret, &valid_bytes);
    assert!(verify_snapshot(secret, &valid_bytes, &tag));

    // Tampered snapshot bytes with original HMAC tag
    let mut tampered = valid_bytes.clone();
    tampered[20] ^= 0x01;
    assert!(!verify_snapshot(secret, &tampered, &tag));

    // Invalid HMAC tag formats
    assert!(!verify_snapshot(secret, &valid_bytes, ""));
    assert!(!verify_snapshot(secret, &valid_bytes, "hmac-sha256:"));
    assert!(!verify_snapshot(secret, &valid_bytes, "blake3:0000"));
    assert!(!verify_snapshot(
        secret,
        &valid_bytes,
        "hmac-sha256:zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
    ));
    assert!(!verify_snapshot(secret, &valid_bytes, &tag.to_uppercase()));
    assert!(!verify_snapshot(b"wrong-secret", &valid_bytes, &tag));
}

#[test]
fn hostile_oom_length_prefixes_and_deep_nesting_never_panic_or_oom() {
    // Craft snapshots WITH VALID BLAKE3 TRAILERS so the decoder executes past checksum verification
    // and exercises pre-allocation guards directly.

    // 1. Huge string length prefix (u32::MAX) for bytecode_hash
    let mut bad_str = Vec::new();
    bad_str.extend_from_slice(MAGIC);
    bad_str.extend_from_slice(&VERSION_V3.to_be_bytes());
    bad_str.extend_from_slice(&u32::MAX.to_be_bytes());
    bad_str.extend_from_slice(b"abc");
    let bad_str = with_valid_blake3_trailer(bad_str);
    assert!(matches!(
        decode_latest(&bad_str),
        Err(SnapError::LimitExceeded(_)) | Err(SnapError::UnexpectedEof)
    ));

    // 2. Huge string length just under MAX_BYTE_LEN (e.g. 64 MiB) in tiny buffer -> UnexpectedEof
    let mut huge_str = Vec::new();
    huge_str.extend_from_slice(MAGIC);
    huge_str.extend_from_slice(&VERSION_V3.to_be_bytes());
    huge_str.extend_from_slice(&(64_000_000u32).to_be_bytes());
    huge_str.extend_from_slice(b"tiny");
    let huge_str = with_valid_blake3_trailer(huge_str);
    assert_eq!(decode_latest(&huge_str), Err(SnapError::UnexpectedEof));

    // 3. Huge Vec count for PathTable modes (`1_000_000` inside tiny buffer)
    let mut bad_vec = Vec::new();
    bad_vec.extend_from_slice(MAGIC);
    bad_vec.extend_from_slice(&VERSION_V3.to_be_bytes());
    // bytecode_hash = ""
    bad_vec.extend_from_slice(&0u32.to_be_bytes());
    // hasher_id = ""
    bad_vec.extend_from_slice(&0u32.to_be_bytes());
    // PathTable modes len = 1_000_000
    bad_vec.extend_from_slice(&1_000_000u32.to_be_bytes());
    bad_vec.push(0);
    let bad_vec = with_valid_blake3_trailer(bad_vec);
    assert_eq!(decode_latest(&bad_vec), Err(SnapError::UnexpectedEof));

    // 4. Huge `fn_count` passed to `decode_and_migrate`
    let (_, valid_bytes) = minimal_valid_snapshot();
    assert!(matches!(
        decode_and_migrate(&valid_bytes, usize::MAX),
        Err(SnapError::LimitExceeded(_))
    ));

    // 5. Invalid UTF-8 in `bytecode_hash`
    let mut bad_utf8 = Vec::new();
    bad_utf8.extend_from_slice(MAGIC);
    bad_utf8.extend_from_slice(&VERSION_V3.to_be_bytes());
    bad_utf8.extend_from_slice(&2u32.to_be_bytes());
    bad_utf8.extend_from_slice(&[0xff, 0xfe]);
    let bad_utf8 = with_valid_blake3_trailer(bad_utf8);
    assert_eq!(decode_latest(&bad_utf8), Err(SnapError::InvalidUtf8));

    // 6. Deeply nested JsonValue inside PendingHostCall args (> MAX_DEPTH) -> DepthLimitExceeded
    let (_, valid_v3) = minimal_valid_snapshot();
    let mut snap = decode_latest(&valid_v3).unwrap();
    let mut deep = JsonValue::Null;
    for _ in 0..600 {
        deep = JsonValue::Array(vec![deep]);
    }
    snap.pending_host_call.as_mut().unwrap().request.args = deep;
    assert_eq!(encode_v3(&snap), Err(SnapError::DepthLimitExceeded));

    // 7. Invalid regex pattern inside HeapObj::Regex
    let mut snap_rx = decode_latest(&valid_v3).unwrap();
    snap_rx.heap.slots.push(HeapSlot {
        obj: HeapObj::Regex(CompiledRegex {
            pattern: "[unclosed".to_string(),
            inner: regex::Regex::new("ok").unwrap(),
        }),
        byte_cost: 128,
    });
    let rx_bytes = encode_v3(&snap_rx).unwrap();
    assert!(matches!(
        decode_latest(&rx_bytes),
        Err(SnapError::InvalidRegex(_))
    ));

    // 8. Invalid char scalar (UTF-16 surrogate 0xD800) inside const_vals
    let mut bad_char = Vec::new();
    bad_char.extend_from_slice(MAGIC);
    bad_char.extend_from_slice(&VERSION_V3.to_be_bytes());
    // bytecode_hash = "", hasher_id = "", path_table = []
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    // limits: 5 u64s + 0 map entries
    bad_char.extend_from_slice(&[0u8; 5 * 8]);
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    // counters: allow_exec(1), fuel(8), host_calls(8), output(8), finished(1)
    bad_char.extend_from_slice(&[0u8; 1 + 8 + 8 + 8 + 1]);
    // caps: root_cx(4), entries(4), calls_by_capability(4)
    bad_char.extend_from_slice(&[0u8; 12]);
    // heap: used(8), peak(8), max(8), free_list(4), slots(4)
    bad_char.extend_from_slice(&[0u8; 24 + 8]);
    // frames = 0
    bad_char.extend_from_slice(&0u32.to_be_bytes());
    // const_vals = [Some(Value::Char(0xD800))]
    bad_char.extend_from_slice(&1u32.to_be_bytes());
    bad_char.push(1); // Some
    bad_char.push(2); // Value::Char tag
    bad_char.extend_from_slice(&0xD800u32.to_be_bytes());
    let bad_char = with_valid_blake3_trailer(bad_char);
    assert_eq!(decode_latest(&bad_char), Err(SnapError::InvalidChar(0xD800)));

    // Non-empty heap free_list must be rejected
    let mut bad_free_list = Vec::new();
    bad_free_list.extend_from_slice(MAGIC);
    bad_free_list.extend_from_slice(&VERSION_V3.to_be_bytes());
    // bytecode_hash = "", hasher_id = "", path_table = []
    bad_free_list.extend_from_slice(&0u32.to_be_bytes());
    bad_free_list.extend_from_slice(&0u32.to_be_bytes());
    bad_free_list.extend_from_slice(&0u32.to_be_bytes());
    // limits: 5 u64s + 0 map entries
    bad_free_list.extend_from_slice(&[0u8; 5 * 8]);
    bad_free_list.extend_from_slice(&0u32.to_be_bytes());
    // counters: allow_exec(1), fuel(8), host_calls(8), output(8), finished(1)
    bad_free_list.extend_from_slice(&[0u8; 1 + 8 + 8 + 8 + 1]);
    // caps: root_cx(4), entries(4), calls_by_capability(4)
    bad_free_list.extend_from_slice(&[0u8; 12]);
    // heap: used(8), peak(8), max(8), free_list len = 1, entry = 0
    bad_free_list.extend_from_slice(&[0u8; 24]);
    bad_free_list.extend_from_slice(&1u32.to_be_bytes());
    bad_free_list.extend_from_slice(&0u32.to_be_bytes());
    let bad_free_list = with_valid_blake3_trailer(bad_free_list);
    assert!(matches!(
        decode_latest(&bad_free_list),
        Err(SnapError::InvalidFormat(_))
    ));

    // Huge heap free_list length prefix (u32::MAX) -> UnexpectedEof / LimitExceeded without OOM
    let mut oom_free_list = Vec::new();
    oom_free_list.extend_from_slice(&bad_free_list[..bad_free_list.len() - 32 - 8]);
    oom_free_list.extend_from_slice(&u32::MAX.to_be_bytes());
    let oom_free_list = with_valid_blake3_trailer(oom_free_list);
    assert!(matches!(
        decode_latest(&oom_free_list),
        Err(SnapError::LimitExceeded(_)) | Err(SnapError::UnexpectedEof)
    ));
}

#[test]
fn comprehensive_all_variants_binary_roundtrip() {
    let mut limits = VmLimits::default();
    limits
        .max_host_calls_per_cap
        .insert("agents".to_string(), 42);

    let mut caps = CapTable::new(true, &limits);
    let sub_dir = caps.alloc(CapEntry::Dir {
        capability: "repo".to_string(),
        root: "src".to_string(),
        writable: false,
        max_host_calls: Some(5),
        host_calls_used: 2,
    });
    let file_cap = caps.alloc(CapEntry::FileCap {
        capability: "work".to_string(),
        root: ".".to_string(),
        path: "out.txt".to_string(),
        writable: true,
        max_host_calls: None,
        host_calls_used: 1,
    });
    let agent_handle = caps.alloc(CapEntry::AgentHandle {
        id: "agent-99".to_string(),
    });
    caps.calls_by_capability.insert("repo".to_string(), 3);

    // Construct a comprehensive ValueKey covering recursive and cap variants
    let complex_key = ValueKey::Tuple(vec![
        ValueKey::Unit,
        ValueKey::Bool(true),
        ValueKey::Char('λ'),
        ValueKey::I32(-7),
        ValueKey::I64(123_456_789),
        ValueKey::U8(250),
        ValueKey::U32(99),
        ValueKey::U64(1_000_000),
        ValueKey::Usize(5),
        ValueKey::String("k".to_string()),
        ValueKey::Ordering(OrderingVal::Greater),
        ValueKey::DiffTag(DiffTagVal::Insert),
        ValueKey::Array(vec![ValueKey::I32(1)]),
        ValueKey::Vec(vec![ValueKey::U8(2)]),
        ValueKey::Option(Some(Box::new(ValueKey::Bool(false)))),
        ValueKey::Result(Err(Box::new(ValueKey::String("err".to_string())))),
        ValueKey::Struct {
            struct_id: 2,
            fields: vec![ValueKey::I64(9)],
        },
        ValueKey::Enum {
            enum_id: 1,
            variant_idx: 3,
            fields: vec![ValueKey::Unit],
        },
        ValueKey::RegexMatch {
            start: 1,
            end: 4,
            text: "abc".to_string(),
        },
        ValueKey::DiffLine {
            tag: DiffTagVal::Delete,
            value: "old".to_string(),
        },
        ValueKey::CapStruct {
            kind: CapTyKind::Report,
            fields: BTreeMap::from([("ok".to_string(), ValueKey::Bool(true))]),
        },
    ]);

    let complex_place = Place {
        root: PlaceRoot::Local {
            frame_idx: 0,
            reg: 3,
        },
        proj: vec![
            Projection::Field(1),
            Projection::ClosureCapture(0),
            Projection::CapField("summary".to_string()),
            Projection::Index(2),
            Projection::MapKey(complex_key.clone()),
            Projection::MapEntryKey(ValueKey::I32(1)),
            Projection::JsonKey("nested".to_string()),
            Projection::SliceRange { start: 1, end: 4 },
            Projection::AsBytes,
            Projection::Deref,
            Projection::IterPendingItem,
            Projection::IterPeekedItem,
        ],
        is_mut: true,
    };

    let mut btree_map = BTreeMap::new();
    btree_map.insert(
        ValueKey::String("alpha".to_string()),
        (Value::Heap(HeapId(0)), Value::F64(-0.0)),
    );
    let mut btree_set = BTreeMap::new();
    btree_set.insert(ValueKey::I64(77), Value::I64(77));

    let mut det_map = DetHashMap::new();
    det_map.insert(
        ValueKey::String("first".to_string()),
        (Value::Heap(HeapId(0)), Value::I64(1)),
    );
    det_map.insert(
        ValueKey::String("second".to_string()),
        (Value::Heap(HeapId(0)), Value::I64(2)),
    );
    let mut det_set = DetHashMap::new();
    det_set.insert(ValueKey::U32(8), Value::U32(8));

    let mut slots = Vec::new();
    let push_slot = |slots: &mut Vec<HeapSlot>, obj: HeapObj| {
        let byte_cost = obj.estimated_bytes();
        slots.push(HeapSlot { obj, byte_cost });
    };

    push_slot(&mut slots, HeapObj::String("hello-tine".to_string()));
    push_slot(&mut slots, HeapObj::Tuple(vec![Value::Unit, Value::Bool(true)]));
    push_slot(&mut slots, HeapObj::Array(vec![Value::I32(-4), Value::U8(9)]));
    push_slot(&mut slots, HeapObj::Vec(vec![Value::Char('🦀'), Value::Usize(11)]));
    push_slot(
        &mut slots,
        HeapObj::Struct {
            struct_id: 4,
            fields: vec![Value::U64(99), Value::FnPtr(1)],
        },
    );
    push_slot(
        &mut slots,
        HeapObj::Enum {
            enum_id: 2,
            variant_idx: 1,
            fields: vec![Value::Ordering(OrderingVal::Less)],
        },
    );
    push_slot(
        &mut slots,
        HeapObj::CapStruct {
            kind: CapTyKind::Metadata,
            fields: BTreeMap::from([("len".to_string(), Value::U64(512))]),
        },
    );
    push_slot(
        &mut slots,
        HeapObj::Grant(GrantVal::Dir {
            capability: "repo".to_string(),
            root: "src".to_string(),
            writable: false,
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::Grant(GrantVal::File {
            capability: "work".to_string(),
            path: "a.txt".to_string(),
            writable: true,
        }),
    );
    push_slot(&mut slots, HeapObj::Box(Value::DiffTag(DiffTagVal::Equal)));
    push_slot(
        &mut slots,
        HeapObj::DynTrait {
            vtable_id: 3,
            box_hid: HeapId(9),
        },
    );
    push_slot(&mut slots, HeapObj::Option(Some(Value::Cap(sub_dir))));
    push_slot(&mut slots, HeapObj::Result(Err(Value::Heap(HeapId(0)))));
    push_slot(
        &mut slots,
        HeapObj::Range {
            start: Some(Value::I64(1)),
            end: Some(Value::I64(10)),
            inclusive: true,
        },
    );
    push_slot(&mut slots, HeapObj::BTreeMap(btree_map));
    push_slot(&mut slots, HeapObj::BTreeSet(btree_set));
    push_slot(&mut slots, HeapObj::HashMap(det_map));
    push_slot(&mut slots, HeapObj::HashSet(det_set));
    push_slot(
        &mut slots,
        HeapObj::MapEntry {
            map_hid: HeapId(14),
            key_val: Value::Heap(HeapId(0)),
            key: ValueKey::String("alpha".to_string()),
            is_btree: true,
        },
    );
    push_slot(&mut slots, HeapObj::Json(JsonRepr::Float(3.125)));
    push_slot(&mut slots, HeapObj::Json(JsonRepr::Object(HeapId(14))));
    push_slot(
        &mut slots,
        HeapObj::Regex(CompiledRegex {
            pattern: r"^route_\d+$".to_string(),
            inner: regex::Regex::new(r"^route_\d+$").unwrap(),
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::RegexMatch {
            start: 0,
            end: 7,
            text: HeapId(0),
        },
    );
    push_slot(
        &mut slots,
        HeapObj::Captures {
            groups: vec![Some(HeapId(0)), None],
        },
    );
    push_slot(
        &mut slots,
        HeapObj::DiffLine {
            tag: DiffTagVal::Insert,
            value: HeapId(0),
        },
    );
    push_slot(
        &mut slots,
        HeapObj::TineError {
            variant: "NotFound".to_string(),
            message: HeapId(0),
        },
    );
    push_slot(
        &mut slots,
        HeapObj::Closure {
            fn_idx: 2,
            captures: vec![
                ClosureCapture::Owned(Value::I64(5)),
                ClosureCapture::Ref(complex_place.clone()),
            ],
        },
    );
    // Representative IterNode variants
    push_slot(
        &mut slots,
        HeapObj::Iter(IterNode::StrSplit {
            src: StrSliceRef {
                root: PlaceRoot::StaticStr(1),
                base_start: 0,
                base_end: 12,
            },
            pat: StrPat::Str("::".to_string()),
            pos: 3,
            finished: false,
            empty_stage: 1,
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::Iter(IterNode::Range {
            cur_front: -10,
            cur_back: 100,
            ty: ScalarTy::I64,
            empty: false,
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::Iter(IterNode::Peekable {
            inner: HeapId(28),
            peeked: Some(Some(Value::I64(-10))),
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::Iter(IterNode::MapIter {
            map_hid: HeapId(14),
            keys: vec![ValueKey::String("alpha".to_string())],
            front: 0,
            back: 1,
            is_btree: true,
            kind: MapIterKind::IterMut,
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::Iter(IterNode::MapIntoIter {
            entries: vec![(Value::I32(1), Value::Bool(false))],
            front: 0,
            back: 1,
            kind: MapIntoKind::Entries,
        }),
    );
    push_slot(
        &mut slots,
        HeapObj::Iter(IterNode::SliceIter {
            source: SliceRootKind::HeapStrBytes(HeapId(0)),
            base_start: 0,
            front: 1,
            back: 5,
            is_mut: false,
        }),
    );

    let used_bytes: u64 = slots.iter().map(|s| s.byte_cost).sum();
    let heap = MeteredHeap {
        slots,
        used_bytes,
        peak_bytes: used_bytes + 1024,
        max_memory_bytes: limits.max_memory_bytes,
    };

    let frames = vec![
        CallFrame {
            fn_idx: 0,
            pc: 14,
            regs: vec![
                Value::Cap(caps.root_cx),
                Value::Ref(complex_place.clone()),
                Value::F64(-0.0),
                Value::Cap(file_cap),
            ],
            capture_aliases: vec![None, Some(complex_place.clone()), None, None],
            return_target: ReturnTarget::TopLevel,
            fn_fuel: 55,
            active_iter: Some(IterEvalState {
                target: IterFinishTarget::WritePeek {
                    peekable_id: HeapId(29),
                    dst_opt: 2,
                },
                stack: vec![IterFrame {
                    iter_id: HeapId(29),
                    reverse: true,
                    phase: IterFramePhase::ZipWaitRight {
                        left_item: Value::I64(42),
                    },
                }],
                pending_value: Some(None),
            }),
            active_fmt: None,
            active_sort_by: Some(SortByState {
                dst: 1,
                target: MutSliceTarget {
                    hid: HeapId(3),
                    start: 0,
                    end: 2,
                },
                closure: Value::Heap(HeapId(26)),
                items_hid: HeapId(3),
                len: 2,
                indices: vec![1, 0],
                scratch: vec![0, 1],
                width: 1,
                start: 0,
                mid: 1,
                end: 2,
                i: 0,
                j: 1,
                k: 0,
                phase: SortByPhase::WaitCmp,
                last_cmp: Some(OrderingVal::Greater),
            }),
            active_sort_key: Some(SortKeyState {
                dst: 2,
                target: MutSliceTarget {
                    hid: HeapId(3),
                    start: 0,
                    end: 2,
                },
                closure: Value::FnPtr(1),
                items_hid: HeapId(3),
                len: 2,
                next_idx: 1,
                keys: vec![Value::I64(10)],
            }),
            active_join: None,
        },
        CallFrame {
            fn_idx: 1,
            pc: 3,
            regs: vec![Value::Cap(agent_handle)],
            capture_aliases: vec![None],
            return_target: ReturnTarget::MapEntryOrInsert {
                dst: 0,
                map_hid: HeapId(14),
                key_val: Value::Heap(HeapId(0)),
                key: complex_key,
                is_btree: false,
            },
            fn_fuel: 12,
            active_iter: None,
            active_fmt: None,
            active_sort_by: None,
            active_sort_key: None,
            active_join: None,
        },
    ];

    let snap = VmSnapshotData {
        bytecode_hash: format!("blake3:{}", "a".repeat(64)),
        hasher_id: HASHER_ID.to_string(),
        path_table: PathTable {
            modes: vec![FnExecMode::Vm, FnExecMode::Compiled, FnExecMode::Vm],
        },
        limits,
        allow_exec: true,
        fuel_used: 987_654,
        host_calls_used: 12,
        output_bytes_used: 256,
        caps,
        heap,
        frames,
        const_vals: vec![None, Some(Value::Heap(HeapId(0)))],
        pending_host_call: Some(PendingHostCall {
            dst: 3,
            request: HostCallRequest {
                capability: "rand".to_string(),
                method: "range".to_string(),
                args: JsonValue::Object(BTreeMap::from([
                    ("high".to_string(), JsonValue::String("5".to_string())),
                    ("low".to_string(), JsonValue::String("0".to_string())),
                ])),
                payload: Vec::new(),
            },
            cap_id: Some(CapId(7)),
            kind: PendingHostCallKind::RandShuffle {
                rand_cap_id: CapId(7),
                slice_place: complex_place,
                i: 4,
                len: 5,
            },
        }),
        stdout: "hello stdout\n".to_string(),
        stderr: "warn stderr\n".to_string(),
        fn_fuel_stats: vec![
            FnFuelStats {
                fn_idx: 0,
                name: "run".to_string(),
                calls: 1,
                total_fuel: 900,
                max_single_call_fuel: 900,
            },
            FnFuelStats {
                fn_idx: 1,
                name: "pure_helper".to_string(),
                calls: 7,
                total_fuel: 87_654,
                max_single_call_fuel: 15_000,
            },
        ],
        finished: false,
    };

    let bytes = encode_v3(&snap).expect("encode_v3");
    let meta = inspect(&bytes).expect("inspect");
    assert_eq!(meta.version, LATEST_VERSION);
    assert_eq!(meta.frame_count, 2);
    assert_eq!(meta.fuel_used, 987_654);

    let decoded = decode_latest(&bytes).expect("decode_latest");
    assert_eq!(decoded, snap);

    // Verify signed zero bit pattern (-0.0) preserved bit-exact
    if let Value::F64(f) = decoded.frames[0].regs[2] {
        assert_eq!(f.to_bits(), (-0.0f64).to_bits());
    } else {
        panic!("expected F64 in reg 2");
    }

    // Verify NaN bit pattern preservation
    let custom_nan = f64::from_bits(0x7ff8_1234_5678_9abc);
    let mut nan_snap = snap;
    nan_snap.frames[0].regs[2] = Value::F64(custom_nan);
    let nan_bytes = encode_v3(&nan_snap).expect("encode nan");
    let nan_decoded = decode_latest(&nan_bytes).expect("decode nan");
    if let Value::F64(f) = nan_decoded.frames[0].regs[2] {
        assert_eq!(f.to_bits(), custom_nan.to_bits());
    } else {
        panic!("expected F64 NaN in reg 2");
    }

    // Exercise every PendingHostCallKind, ReturnTarget, IterNode, and IterFramePhase variant round-trip
    let mut base_snap = nan_snap;
    base_snap.frames[0].regs[2] = Value::F64(1.25);

    let all_pending_kinds = [
        PendingHostCallKind::DirGlob,
        PendingHostCallKind::DirReadToString,
        PendingHostCallKind::DirRead,
        PendingHostCallKind::DirMetadata,
        PendingHostCallKind::DirExists,
        PendingHostCallKind::DirReadDir,
        PendingHostCallKind::DirFile {
            capability: "repo".into(),
            root: ".".into(),
            path: "a.txt".into(),
            writable: false,
            max_host_calls: Some(3),
        },
        PendingHostCallKind::DirSubdir {
            capability: "work".into(),
            root: "sub".into(),
            writable: true,
            max_host_calls: None,
        },
        PendingHostCallKind::Unit,
        PendingHostCallKind::FileReadToString,
        PendingHostCallKind::FileRead,
        PendingHostCallKind::AgentsSpawn,
        PendingHostCallKind::AgentsWait,
        PendingHostCallKind::AgentsJoinAll { count: 4 },
        PendingHostCallKind::AgentsJoinAny {
            remaining_handles: vec![CapId(1), CapId(2)],
        },
        PendingHostCallKind::JudgeAsk,
        PendingHostCallKind::JudgeCheckCommand,
        PendingHostCallKind::ExecRun,
        PendingHostCallKind::TranscriptRead,
        PendingHostCallKind::TranscriptPropose,
        PendingHostCallKind::TranscriptStats,
        PendingHostCallKind::ClockNow,
        PendingHostCallKind::RandU64,
        PendingHostCallKind::RandRange,
        PendingHostCallKind::RandShuffle {
            rand_cap_id: CapId(7),
            slice_place: Place::heap(HeapId(3), true),
            i: 2,
            len: 5,
        },
    ];
    for kind in all_pending_kinds {
        let mut s = base_snap.clone();
        s.pending_host_call.as_mut().unwrap().kind = kind;
        let enc = encode_v3(&s).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s);
    }

    let all_return_targets = [
        ReturnTarget::TopLevel,
        ReturnTarget::WriteReg { dst: 4 },
        ReturnTarget::WriteConst {
            const_idx: 2,
            dst: 1,
        },
        ReturnTarget::IterAdvance {
            iter_id: HeapId(27),
        },
        ReturnTarget::SortByCmp,
        ReturnTarget::SortByKeyEval,
        ReturnTarget::MapEntryAndModify {
            dst: 3,
            self_val: Value::Heap(HeapId(18)),
        },
        ReturnTarget::MapEntryOrInsert {
            dst: 2,
            map_hid: HeapId(14),
            key_val: Value::I64(1),
            key: ValueKey::I64(1),
            is_btree: true,
        },
    ];
    for rt in all_return_targets {
        let mut s = base_snap.clone();
        s.frames[0].return_target = rt;
        let enc = encode_v3(&s).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s);
    }

    let str_ref = StrSliceRef {
        root: PlaceRoot::Heap(HeapId(0)),
        base_start: 0,
        base_end: 5,
    };
    let all_iter_nodes = [
        IterNode::SliceIter {
            source: SliceRootKind::HeapVec(HeapId(3)),
            base_start: 0,
            front: 0,
            back: 2,
            is_mut: true,
        },
        IterNode::SliceWindows {
            source: SliceRootKind::HeapArray(HeapId(2)),
            base_start: 0,
            len: 2,
            size: 1,
            front: 0,
            back: 2,
        },
        IterNode::SliceChunks {
            source: SliceRootKind::StaticBytes(0),
            base_start: 0,
            len: 4,
            size: 2,
            front: 0,
            back: 2,
        },
        IterNode::VecIntoIter {
            items: vec![Value::I64(1)],
            front: 0,
            back: 1,
        },
        IterNode::StrChars {
            src: str_ref.clone(),
            front: 0,
            back: 5,
        },
        IterNode::StrBytes {
            src: str_ref.clone(),
            front: 0,
            back: 5,
        },
        IterNode::StrLines {
            src: str_ref.clone(),
            front: 0,
            back: 5,
        },
        IterNode::StrSplit {
            src: str_ref.clone(),
            pat: StrPat::Char(','),
            pos: 0,
            finished: false,
            empty_stage: 0,
        },
        IterNode::StrRsplit {
            src: str_ref.clone(),
            pat: StrPat::Str("::".into()),
            end: 5,
            finished: true,
            empty_stage: 2,
        },
        IterNode::StrSplitWhitespace {
            src: str_ref,
            front: 0,
            back: 5,
        },
        IterNode::MapIter {
            map_hid: HeapId(14),
            keys: vec![ValueKey::Unit],
            front: 0,
            back: 1,
            is_btree: false,
            kind: MapIterKind::ValuesMut,
        },
        IterNode::MapIntoIter {
            entries: vec![],
            front: 0,
            back: 0,
            kind: MapIntoKind::Keys,
        },
        IterNode::SetIter {
            set_hid: HeapId(15),
            keys: vec![ValueKey::I64(77)],
            front: 0,
            back: 1,
            is_btree: true,
        },
        IterNode::SetIntoIter {
            items: vec![Value::U32(8)],
            front: 0,
            back: 1,
        },
        IterNode::OptionIter {
            opt_hid: HeapId(11),
            yielded: false,
            is_mut: false,
        },
        IterNode::OptionIntoIter {
            item: Some(Value::Unit),
        },
        IterNode::Range {
            cur_front: 0,
            cur_back: 10,
            ty: ScalarTy::Usize,
            empty: false,
        },
        IterNode::Map {
            inner: HeapId(27),
            func: Value::FnPtr(0),
        },
        IterNode::Filter {
            inner: HeapId(27),
            pred: Value::FnPtr(0),
            pending_item: Some(Value::I64(1)),
        },
        IterNode::FilterMap {
            inner: HeapId(27),
            func: Value::FnPtr(0),
        },
        IterNode::FlatMap {
            inner: HeapId(27),
            func: Value::FnPtr(0),
            current_sub: Some(HeapId(28)),
        },
        IterNode::Flatten {
            inner: HeapId(27),
            current_sub: None,
        },
        IterNode::Enumerate {
            inner: HeapId(27),
            count: 3,
        },
        IterNode::Zip {
            left: HeapId(27),
            right: HeapId(28),
        },
        IterNode::Chain {
            first: HeapId(27),
            second: HeapId(28),
            first_done: true,
            second_done: false,
        },
        IterNode::Take {
            inner: HeapId(27),
            remaining: 5,
        },
        IterNode::Skip {
            inner: HeapId(27),
            remaining: 2,
        },
        IterNode::Rev { inner: HeapId(27) },
        IterNode::Peekable {
            inner: HeapId(27),
            peeked: None,
        },
        IterNode::Copied { inner: HeapId(27) },
        IterNode::Cloned { inner: HeapId(27) },
        IterNode::Inspect {
            inner: HeapId(27),
            func: Value::FnPtr(0),
            pending_item: None,
        },
    ];
    for node in all_iter_nodes {
        let mut s = base_snap.clone();
        s.heap.slots.push(HeapSlot {
            obj: HeapObj::Iter(node),
            byte_cost: 64,
        });
        let enc = encode_v3(&s).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s);
    }

    let all_iter_phases = [
        IterFramePhase::Start,
        IterFramePhase::ForwardResult,
        IterFramePhase::TakeWait,
        IterFramePhase::SkipWait,
        IterFramePhase::EnumerateWait,
        IterFramePhase::CopiedWait,
        IterFramePhase::ClonedWait,
        IterFramePhase::ChainFirstWait,
        IterFramePhase::ChainSecondWait,
        IterFramePhase::ZipLeftWait,
        IterFramePhase::ZipWaitRight {
            left_item: Value::Bool(true),
        },
        IterFramePhase::MapWaitInput,
        IterFramePhase::MapWaitClosure,
        IterFramePhase::FilterWaitInput,
        IterFramePhase::FilterWaitPred,
        IterFramePhase::FilterMapWaitInput,
        IterFramePhase::FilterMapWaitClosure,
        IterFramePhase::InspectWaitInput,
        IterFramePhase::InspectWaitClosure,
        IterFramePhase::FlattenWaitOuter,
        IterFramePhase::FlattenWaitSub,
        IterFramePhase::FlatMapWaitOuter,
        IterFramePhase::FlatMapWaitClosure,
        IterFramePhase::FlatMapWaitSub,
    ];
    for phase in all_iter_phases {
        let mut s = base_snap.clone();
        s.frames[0].active_iter.as_mut().unwrap().stack[0].phase = phase;
        let enc = encode_v3(&s).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s);
    }
}

#[test]
fn b5_v3_future_join_codec_roundtrip_and_v2_rejects() {
    let (_, valid_v3) = minimal_valid_snapshot();
    let base_snap = decode_latest(&valid_v3).unwrap();

    let inner_frame = CallFrame {
        fn_idx: 2,
        pc: 5,
        regs: vec![Value::I64(42)],
        capture_aliases: vec![None],
        return_target: ReturnTarget::JoinSlot {
            join_frame_idx: 0,
            slot_idx: 1,
        },
        fn_fuel: 17,
        active_iter: None,
        active_fmt: None,
        active_sort_by: None,
        active_sort_key: None,
        active_join: None,
    };

    let future_states = [
        FutureState::PendingFn {
            fn_idx: 1,
            captures: vec![
                ClosureCapture::Owned(Value::Usize(9)),
                ClosureCapture::Ref(Place::local(0, 1, false)),
            ],
            args: vec![Value::Bool(true)],
        },
        FutureState::PendingCapCall {
            receiver: Some(Value::Cap(CapId(0))),
            cap_type: "Dir".to_string(),
            method: "read_to_string".to_string(),
            host_method: Some("read_to_string".to_string()),
            args: vec![Value::Heap(HeapId(0))],
        },
        FutureState::Suspended {
            base_frame_idx: 1,
            frames: vec![inner_frame],
        },
        FutureState::AwaitingCapReply,
        FutureState::Ready(Value::I32(123)),
        FutureState::Completed,
    ];

    for fs in future_states {
        let mut s = base_snap.clone();
        let obj = HeapObj::Future(fs);
        let byte_cost = obj.estimated_bytes();
        s.heap.slots.push(HeapSlot { obj, byte_cost });
        let enc = encode_v3(&s).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s);
        assert!(matches!(
            encode_v2(&s),
            Err(SnapError::UnsupportedVersion(_))
        ));
    }

    // CallFrame::active_join & ReturnTarget::JoinSlot & PendingHostCallKind::JoinCapReply
    let mut s_join = base_snap.clone();
    s_join.frames[0].return_target = ReturnTarget::JoinSlot {
        join_frame_idx: 0,
        slot_idx: 2,
    };
    s_join.frames[0].active_join = Some(JoinEvalState {
        dst: 3,
        is_any: true,
        slots: vec![HeapId(0), HeapId(1)],
        results: vec![Some(Value::I64(10)), None],
        cursor: 1,
    });
    s_join.pending_host_call.as_mut().unwrap().kind = PendingHostCallKind::JoinCapReply {
        future_id: HeapId(1),
        join_frame_idx: 0,
        inner: Box::new(PendingHostCallKind::DirReadToString),
    };
    let enc_join = encode_v3(&s_join).unwrap();
    assert_eq!(decode_latest(&enc_join).unwrap(), s_join);
    assert!(matches!(
        encode_v2(&s_join),
        Err(SnapError::UnsupportedVersion(_))
    ));

    // Phase 3A V3-only CapTyKind variants and PendingHostCallKind variants reject in V2
    for cap_kind in [
        CapTyKind::JudgeQuestion,
        CapTyKind::JudgeAnswer,
        CapTyKind::JudgeResponse,
        CapTyKind::CommandCheckMetadata,
        CapTyKind::CommandCheckResult,
        CapTyKind::ExecOpts,
        CapTyKind::TranscriptTurn,
        CapTyKind::TranscriptProposeResult,
        CapTyKind::TranscriptStats,
    ] {
        let mut s_cap = base_snap.clone();
        let obj = HeapObj::CapStruct {
            kind: cap_kind,
            fields: BTreeMap::new(),
        };
        let byte_cost = obj.estimated_bytes();
        s_cap.heap.slots.push(HeapSlot { obj, byte_cost });
        let enc = encode_v3(&s_cap).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s_cap);
        assert!(matches!(
            encode_v2(&s_cap),
            Err(SnapError::UnsupportedVersion(_))
        ));
    }
    for v3_kind in [
        PendingHostCallKind::JudgeCheckCommand,
        PendingHostCallKind::TranscriptStats,
    ] {
        let mut s_p = base_snap.clone();
        s_p.pending_host_call.as_mut().unwrap().kind = v3_kind;
        let enc = encode_v3(&s_p).unwrap();
        assert_eq!(decode_latest(&enc).unwrap(), s_p);
        assert!(matches!(
            encode_v2(&s_p),
            Err(SnapError::UnsupportedVersion(_))
        ));
    }
}

#[test]
fn v1_v2_v3_snapshot_compatibility_and_free_list_rejection() {
    let (module, v3_bytes) = minimal_valid_snapshot();
    assert_eq!(inspect(&v3_bytes).unwrap().version, VERSION_V3);
    let snap = decode_latest(&v3_bytes).unwrap();

    // V1/V2 backward encode & migration roundtrip for compatible snapshots
    let v1_bytes = encode_v1(&snap).expect("encode_v1");
    assert_eq!(inspect(&v1_bytes).unwrap().version, VERSION_V1);
    let migrated_v1 = decode_and_migrate(&v1_bytes, module.functions.len()).expect("migrate v1");
    assert_eq!(migrated_v1, snap);
    let migrated_v1_to_latest =
        migrate_to_latest(&v1_bytes, module.functions.len()).expect("migrate_to_latest v1");
    assert_eq!(inspect(&migrated_v1_to_latest).unwrap().version, VERSION_V3);
    let mut vm_from_v1 = restore_vm(&migrated_v1_to_latest, module.clone()).expect("restore v1");
    assert!(matches!(
        vm_from_v1.resume(Ok(JsonValue::Int(123))),
        VmOutcome::Finished(_)
    ));

    let v2_bytes = encode_v2(&snap).expect("encode_v2");
    assert_eq!(inspect(&v2_bytes).unwrap().version, VERSION_V2);
    let migrated_v2 = decode_and_migrate(&v2_bytes, module.functions.len()).expect("migrate v2");
    assert_eq!(migrated_v2, snap);
    let migrated_v2_to_latest =
        migrate_to_latest(&v2_bytes, module.functions.len()).expect("migrate_to_latest v2");
    assert_eq!(inspect(&migrated_v2_to_latest).unwrap().version, VERSION_V3);
    let mut vm_from_v2 = restore_vm(&migrated_v2_to_latest, module).expect("restore v2");
    assert!(matches!(
        vm_from_v2.resume(Ok(JsonValue::Int(456))),
        VmOutcome::Finished(_)
    ));
}
