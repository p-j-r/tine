use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;
use tine_ifgen::{
    CX_SOURCE_REL_PATH, CapRouting, GENERATED_CAPS_REL_PATH, GENERATED_ERLANG_REL_PATH,
    GENERATED_TOOL_DOC_REL_PATH, ReceiverKind, WIRE_METHODS_BEGIN_MARKER, WIRE_METHODS_END_MARKER,
    WIRE_PROTOCOL_REL_PATH, check_up_to_date, generate_all, parse_cx_file,
    render_doc::{render_rust_tool_doc, render_rust_tool_doc_for_profile},
    render_wire::{render_wire_methods_block, splice_wire_methods_doc},
};
use tine_proto::CapProfile;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tine_ifgen has workspace parent")
        .to_path_buf()
}

fn setup_temp_workspace() -> TempDir {
    let temp = TempDir::new().expect("create temp dir");
    let src_cx = workspace_root().join(CX_SOURCE_REL_PATH);
    let dst_cx = temp.path().join(CX_SOURCE_REL_PATH);
    fs::create_dir_all(dst_cx.parent().unwrap()).expect("create tine_std/src in temp");
    fs::copy(&src_cx, &dst_cx).expect("copy cx.rs into temp workspace");
    temp
}

#[test]
fn parse_real_cx_extracts_all_fields_types_methods_and_routing() {
    let cx_path = workspace_root().join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path).expect("parse cx.rs");

    assert!(iface.cx_doc.contains("Root capability bundle"));

    let expected_cx = [
        ("repo", "Dir", CapRouting::Local),
        ("work", "Dir", CapRouting::Local),
        ("agents", "Agents", CapRouting::Brain),
        ("judge", "Judge", CapRouting::Brain),
        ("exec", "Exec", CapRouting::Brain),
        ("transcript", "Transcript", CapRouting::Brain),
        ("clock", "Clock", CapRouting::Local),
        ("rand", "Rand", CapRouting::Local),
        ("vc", "Vc", CapRouting::Brain),
    ];
    assert_eq!(iface.cx_fields.len(), expected_cx.len());
    for (field, (name, ty, routing)) in iface.cx_fields.iter().zip(expected_cx.iter()) {
        assert_eq!(field.name, *name);
        assert_eq!(field.ty, *ty);
        assert_eq!(field.routing, Some(*routing));
    }

    let expected_types = [
        "Dir",
        "FileCap",
        "Agents",
        "Judge",
        "Exec",
        "Transcript",
        "Clock",
        "Rand",
        "Vc",
        "VcRepo",
        "VcTree",
        "Task",
        "Report",
        "JudgeQuestion",
        "JudgeAnswer",
        "JudgeResponse",
        "CommandCheckMetadata",
        "CommandCheckResult",
        "ExecOpts",
        "ExecResult",
        "TranscriptTurn",
        "TranscriptProposeResult",
        "TranscriptStats",
        "Metadata",
        "DirEntry",
        "VcDirEntry",
        "VcMetadata",
        "SearchHit",
        "LogEntry",
        "BlameLine",
        "Diagnostic",
        "VcEdit",
        "CommitReq",
        "RevisionRef",
        "CheckRun",
        "SubmitStatus",
        "ChangeStatus",
        "AgentHandle",
        "Grant",
    ];
    assert_eq!(iface.cap_types.len(), expected_types.len());
    for name in expected_types {
        assert!(
            iface.find_cap_type(name).is_some(),
            "missing type `{name}`"
        );
    }
    assert!(iface.find_cap_type("Cx").is_none());

    // Capability structs have private fields only -> `fields` must be empty.
    let dir = iface.find_cap_type("Dir").unwrap();
    assert!(dir.is_capability);
    assert_eq!(dir.routing, Some(CapRouting::Local));
    assert!(dir.fields.is_empty());
    assert_eq!(dir.methods.len(), 16);

    let dir_ro = iface.find_method("Dir", "read_only").unwrap();
    assert!(!dir_ro.is_async);
    assert_eq!(dir_ro.receiver, ReceiverKind::Value);
    assert_eq!(dir_ro.ret_ty, "Dir");
    assert_eq!(dir_ro.host_method, None);

    let dir_write_bytes = iface.find_method("Dir", "write_bytes").unwrap();
    assert!(dir_write_bytes.is_async);
    assert_eq!(dir_write_bytes.receiver, ReceiverKind::Ref);
    assert_eq!(dir_write_bytes.params.len(), 2);
    assert_eq!(dir_write_bytes.params[0].name, "rel_path");
    assert_eq!(dir_write_bytes.params[0].ty, "&str");
    assert_eq!(dir_write_bytes.params[1].name, "contents");
    assert_eq!(dir_write_bytes.params[1].ty, "&[u8]");
    assert_eq!(dir_write_bytes.ret_ty, "Result<()>");
    assert_eq!(dir_write_bytes.host_method.as_deref(), Some("write_bytes"));

    let file_cap = iface.find_cap_type("FileCap").unwrap();
    assert!(file_cap.is_capability);
    assert_eq!(file_cap.routing, Some(CapRouting::Local));
    assert_eq!(file_cap.methods.len(), 5);
    assert_eq!(
        iface.find_method("FileCap", "read_only").unwrap().receiver,
        ReceiverKind::Value
    );

    let grant = iface.find_cap_type("Grant").unwrap();
    assert!(grant.is_enum);
    assert!(!grant.is_capability);
    assert_eq!(grant.variants.len(), 3);
    assert_eq!(grant.variants[0].name, "Dir");
    assert_eq!(grant.variants[0].fields.len(), 3);
    assert_eq!(grant.variants[1].name, "File");
    assert_eq!(grant.variants[1].fields.len(), 3);
    assert_eq!(grant.variants[2].name, "Vc");
    assert_eq!(grant.variants[2].fields.len(), 4);

    let task = iface.find_cap_type("Task").unwrap();
    assert_eq!(task.fields.len(), 4);
    let task_new = iface.find_method("Task", "new").unwrap();
    assert_eq!(task_new.receiver, ReceiverKind::None);
    assert_eq!(task_new.params[0].ty, "impl Into<String>");
    assert_eq!(task_new.ret_ty, "Self");

    let report = iface.find_cap_type("Report").unwrap();
    assert_eq!(report.fields.len(), 6);
    assert_eq!(report.methods.len(), 8);
    assert_eq!(
        iface
            .find_method("Report", "from_json_value")
            .unwrap()
            .receiver,
        ReceiverKind::None
    );

    let rand_ty = iface.find_cap_type("Rand").unwrap();
    assert!(rand_ty.is_capability);
    assert_eq!(rand_ty.routing, Some(CapRouting::Local));
    let shuffle = iface.find_method("Rand", "shuffle").unwrap();
    assert!(shuffle.is_async);
    assert_eq!(shuffle.generics, vec!["T".to_string()]);
    assert_eq!(shuffle.params[0].name, "items");
    assert_eq!(shuffle.params[0].ty, "&mut [T]");
    assert_eq!(shuffle.host_method, None);

    // Free functions (`join_all`, `join_any`), ignoring private helpers (`decode_u64`, etc.).
    assert_eq!(iface.free_fns.len(), 2);
    let join_all = iface.find_free_fn("join_all").unwrap();
    assert!(join_all.is_async);
    assert_eq!(join_all.generics, vec!["T".to_string()]);
    assert_eq!(join_all.params[0].name, "items");
    assert_eq!(join_all.params[0].ty, "Vec<T>");
    assert_eq!(join_all.ret_ty, "Vec<T::Output>");
    assert_eq!(join_all.host_capability.as_deref(), Some("agents"));
    assert_eq!(join_all.host_method.as_deref(), Some("join_all"));
    assert_eq!(join_all.routing, Some(CapRouting::Brain));

    let join_any = iface.find_free_fn("join_any").unwrap();
    assert!(join_any.is_async);
    assert_eq!(join_any.generics, vec!["T".to_string()]);
    assert_eq!(join_any.params[0].name, "items");
    assert_eq!(join_any.params[0].ty, "Vec<T>");
    assert_eq!(
        join_any.ret_ty,
        "Result<(usize, T::Output, Vec<T::Remaining>)>"
    );
    assert_eq!(join_any.host_capability.as_deref(), Some("agents"));
    assert_eq!(join_any.host_method.as_deref(), Some("join_any"));
    assert_eq!(join_any.routing, Some(CapRouting::Brain));
}

#[test]
fn generate_temp_workspace_and_detect_stale_files() {
    let temp = setup_temp_workspace();
    let root = temp.path();

    // Initially all 4 outputs are missing -> all 4 reported out-of-date.
    let missing = check_up_to_date(root).expect("check missing files");
    assert_eq!(missing.len(), 4);

    let generated_paths = generate_all(root).expect("generate all in temp workspace");
    assert_eq!(generated_paths.len(), 4);
    for path in &generated_paths {
        assert!(path.is_file(), "expected generated file {}", path.display());
    }

    assert!(
        check_up_to_date(root).expect("check up to date").is_empty(),
        "expected no stale files immediately after generate_all"
    );

    // Determinism check: second run yields byte-identical output.
    let first_caps = fs::read_to_string(root.join(GENERATED_CAPS_REL_PATH)).unwrap();
    let first_erl = fs::read_to_string(root.join(GENERATED_ERLANG_REL_PATH)).unwrap();
    let first_doc = fs::read_to_string(root.join(GENERATED_TOOL_DOC_REL_PATH)).unwrap();

    generate_all(root).expect("second generate_all");
    assert_eq!(
        first_caps,
        fs::read_to_string(root.join(GENERATED_CAPS_REL_PATH)).unwrap()
    );
    assert_eq!(
        first_erl,
        fs::read_to_string(root.join(GENERATED_ERLANG_REL_PATH)).unwrap()
    );
    assert_eq!(
        first_doc,
        fs::read_to_string(root.join(GENERATED_TOOL_DOC_REL_PATH)).unwrap()
    );

    // Modify one file and confirm check_up_to_date detects only that file.
    let erl_path = root.join(GENERATED_ERLANG_REL_PATH);
    fs::write(&erl_path, format!("{first_erl}\n% stale edit\n")).unwrap();
    let stale = check_up_to_date(root).expect("check stale erl");
    assert_eq!(stale, vec![erl_path]);

    // Remove another file and confirm both stale and missing are detected.
    let doc_path = root.join(GENERATED_TOOL_DOC_REL_PATH);
    fs::remove_file(&doc_path).unwrap();
    let stale_two = check_up_to_date(root).expect("check stale + missing");
    assert_eq!(stale_two.len(), 2);
    assert!(stale_two.contains(&root.join(GENERATED_ERLANG_REL_PATH)));
    assert!(stale_two.contains(&doc_path));

    // Regenerate heals everything.
    generate_all(root).expect("heal temp workspace");
    assert!(check_up_to_date(root).unwrap().is_empty());
}

#[test]
fn generated_rust_caps_compiles_with_zero_warnings_and_lookup_works() {
    let temp = setup_temp_workspace();
    generate_all(temp.path()).expect("generate in temp");

    let caps_path = temp.path().join(GENERATED_CAPS_REL_PATH);
    let rlib_out = temp.path().join("libgenerated_caps.rlib");

    // 1. Standalone compilation with zero external dependencies and `-D warnings`.
    let output = Command::new("rustc")
        .args([
            "--edition",
            "2024",
            "--crate-type",
            "lib",
            "--crate-name",
            "generated_caps",
            "-D",
            "warnings",
            "-o",
        ])
        .arg(&rlib_out)
        .arg(&caps_path)
        .output()
        .expect("invoke rustc");
    assert!(
        output.status.success(),
        "rustc standalone failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // 2. Compile and run a test consumer importing `mod generated_caps;` as `tine_check` will.
    let consumer_dir = temp.path().join("consumer");
    fs::create_dir_all(&consumer_dir).unwrap();
    fs::copy(&caps_path, consumer_dir.join("generated_caps.rs")).unwrap();
    let main_rs = consumer_dir.join("main.rs");
    fs::write(
        &main_rs,
        r#"
#![deny(warnings)]
mod generated_caps;

use generated_caps::{
    CAP_TYPES, CX_FIELDS, CapRouting, FREE_CAP_FNS, ReceiverKind,
    find_cap_type, find_cx_field, find_free_fn, find_method,
};

fn main() {
    assert_eq!(CX_FIELDS.len(), 9);
    assert_eq!(CAP_TYPES.len(), 39);
    assert_eq!(FREE_CAP_FNS.len(), 2);

    assert_eq!(find_cx_field("repo").unwrap().routing, Some(CapRouting::Local));
    assert_eq!(find_cx_field("work").unwrap().routing, Some(CapRouting::Local));
    assert_eq!(find_cx_field("clock").unwrap().routing, Some(CapRouting::Local));
    assert_eq!(find_cx_field("rand").unwrap().routing, Some(CapRouting::Local));
    assert_eq!(find_cx_field("agents").unwrap().routing, Some(CapRouting::Brain));
    assert_eq!(find_cx_field("judge").unwrap().routing, Some(CapRouting::Brain));
    assert_eq!(find_cx_field("exec").unwrap().routing, Some(CapRouting::Brain));
    assert_eq!(find_cx_field("transcript").unwrap().routing, Some(CapRouting::Brain));
    assert_eq!(find_cx_field("vc").unwrap().routing, Some(CapRouting::Brain));

    let dir_ty = find_cap_type("Dir").unwrap();
    assert_eq!(dir_ty.routing, Some(CapRouting::Local));
    let read_m = find_method("Dir", "read_to_string").unwrap();
    assert!(read_m.is_async);
    assert_eq!(read_m.receiver, ReceiverKind::Ref);
    assert_eq!(read_m.ret_ty, "Result<String>");

    let join_all = find_free_fn("join_all").unwrap();
    assert_eq!(join_all.routing, Some(CapRouting::Brain));
    assert_eq!(join_all.host_capability, Some("agents"));
    assert_eq!(join_all.host_method, Some("join_all"));
}
"#,
    )
    .unwrap();

    let bin_out = temp.path().join("consumer_bin");
    let compile_consumer = Command::new("rustc")
        .args(["--edition", "2024", "-D", "warnings", "-o"])
        .arg(&bin_out)
        .arg(&main_rs)
        .output()
        .expect("compile consumer");
    assert!(
        compile_consumer.status.success(),
        "consumer compile failed:\n{}",
        String::from_utf8_lossy(&compile_consumer.stderr)
    );

    let run_consumer = Command::new(&bin_out).output().expect("run consumer");
    assert!(
        run_consumer.status.success(),
        "consumer run failed:\n{}",
        String::from_utf8_lossy(&run_consumer.stderr)
    );
}

#[test]
fn generated_erlang_and_doc_cover_all_capabilities() {
    let temp = setup_temp_workspace();
    generate_all(temp.path()).expect("generate in temp");

    let erl = fs::read_to_string(temp.path().join(GENERATED_ERLANG_REL_PATH)).unwrap();
    assert!(erl.contains("-module(eh_tine_dispatch)."));
    assert!(erl.contains("-export([route/2, capabilities/0, methods/1, is_local/1])."));
    assert!(erl.contains("[repo, work, agents, judge, exec, transcript, clock, rand, vc]"));
    assert!(erl.contains("is_local(repo) -> true;"));
    assert!(erl.contains("is_local(work) -> true;"));
    assert!(erl.contains("is_local(clock) -> true;"));
    assert!(erl.contains("is_local(rand) -> true;"));
    assert!(erl.contains("is_local(agents) -> false;"));
    assert!(erl.contains("is_local(judge) -> false;"));
    assert!(erl.contains("is_local(exec) -> false;"));
    assert!(erl.contains("is_local(transcript) -> false;"));
    assert!(erl.contains("is_local(vc) -> false;"));
    assert!(erl.contains("route(repo, read_to_string) -> local;"));
    assert!(erl.contains("route(work, write) -> local;"));
    assert!(erl.contains("route(agents, spawn) -> brain;"));
    assert!(erl.contains("route(agents, join_all) -> brain;"));
    assert!(erl.contains("route(agents, join_any) -> brain;"));
    assert!(erl.contains("route(judge, ask) -> brain;"));
    assert!(erl.contains("route(judge, judge) -> brain;"));
    assert!(erl.contains("route(judge, noul) -> brain;"));
    assert!(erl.contains("route(judge, choice) -> brain;"));
    assert!(erl.contains("route(judge, score) -> brain;"));
    assert!(erl.contains("route(judge, check_command) -> brain;"));
    assert!(erl.contains("route(exec, run) -> brain;"));
    assert!(erl.contains("route(exec, bash) -> brain;"));
    assert!(erl.contains("route(exec, exec) -> brain;"));
    assert!(erl.contains("route(transcript, read) -> brain;"));
    assert!(erl.contains("route(transcript, propose_edits) -> brain;"));
    assert!(erl.contains("route(transcript, stats) -> brain;"));
    assert!(erl.contains("route(clock, now) -> local;"));
    assert!(erl.contains("route(rand, u64) -> local;"));
    assert!(erl.contains("route(rand, range) -> local;"));
    assert!(erl.contains("route(vc, repo) -> brain;"));
    assert!(erl.contains("route(vc, at) -> brain;"));
    assert!(erl.contains("route(vc, subdir) -> brain;"));
    assert!(erl.contains("route(vc, read) -> brain;"));
    assert!(erl.contains("route(vc, submit) -> brain;"));
    assert!(erl.ends_with("route(_, _) -> {error, unknown}.\n"));

    let doc = fs::read_to_string(temp.path().join(GENERATED_TOOL_DOC_REL_PATH)).unwrap();
    assert!(doc.contains("use tine_std::prelude::*;"));
    assert!(doc.contains("pub async fn run(cx: Cx) -> Result<()>"));
    assert!(doc.contains("`parent_dir`"));
    assert!(doc.contains("`assert_matches!`"));
    assert!(doc.contains("`Future` and `IntoFuture` are not in the prelude"));
    assert!(doc.contains("Read-only local workspace directory capability"));
    assert!(doc.contains("Read-write scratch directory capability"));
    for snippet in [
        "`cx.repo`",
        "`cx.work`",
        "`cx.agents`",
        "`cx.judge`",
        "`cx.exec`",
        "`cx.transcript`",
        "`cx.clock`",
        "`cx.rand`",
        "`cx.vc`",
        "join_all",
        "join_any",
        "### `Dir`",
        "### `FileCap`",
        "### `Agents`",
        "### `Judge`",
        "### `Exec`",
        "### `Transcript`",
        "### `Clock`",
        "### `Rand`",
        "### `Vc`",
        "### `VcRepo`",
        "### `VcTree`",
        "### `Task`",
        "### `Report`",
        "### `JudgeQuestion`",
        "### `JudgeAnswer`",
        "### `JudgeResponse`",
        "### `CommandCheckMetadata`",
        "### `CommandCheckResult`",
        "### `ExecOpts`",
        "### `ExecResult`",
        "### `TranscriptTurn`",
        "### `TranscriptProposeResult`",
        "### `TranscriptStats`",
        "### `Metadata`",
        "### `DirEntry`",
        "### `VcDirEntry`",
        "### `VcMetadata`",
        "### `SearchHit`",
        "### `LogEntry`",
        "### `BlameLine`",
        "### `Diagnostic`",
        "### `VcEdit`",
        "### `CommitReq`",
        "### `RevisionRef`",
        "### `CheckRun`",
        "### `SubmitStatus`",
        "### `ChangeStatus`",
        "### `AgentHandle`",
        "### `Grant`",
        "pub async fn shuffle<T>(&self, items: &mut [T]) -> Result<()>",
        "Wot (`cx.vc`) is the default repository interface",
    ] {
        assert!(doc.contains(snippet), "tool doc missing `{snippet}`");
    }
    assert!(!doc.to_ascii_lowercase().contains("grove"));
    assert!(!erl.to_ascii_lowercase().contains("grove"));
}

#[test]
fn render_tool_doc_for_profile_all_matches_full_doc() {
    let cx_path = workspace_root().join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path).expect("parse cx.rs");

    let full = render_rust_tool_doc(&iface);
    let all = render_rust_tool_doc_for_profile(&iface, CapProfile::ALL);
    assert_eq!(full, all);
    assert!(!all.contains("\nProfile: `"));
    assert!(all.contains("Wot (`cx.vc`) is the default repository interface"));
}

#[test]
fn render_tool_doc_for_profile_wot_and_wot_without_work() {
    let cx_path = workspace_root().join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path).expect("parse cx.rs");

    let wot_doc = render_rust_tool_doc_for_profile(&iface, CapProfile::WOT);
    assert!(wot_doc.contains("Profile: `wot`"));
    for snippet in [
        "`cx.vc`",
        "`cx.work`",
        "### `Vc`",
        "### `VcRepo`",
        "### `VcTree`",
        "### `Dir`",
        "### `FileCap`",
        "pub async fn commit(",
        "pub async fn submit(",
        "### `VcEdit`",
        "### `CommitReq`",
        "### `RevisionRef`",
        "### `SubmitStatus`",
    ] {
        assert!(wot_doc.contains(snippet), "wot doc missing `{snippet}`");
    }
    assert!(!wot_doc.contains("| `cx.repo` |"));
    assert!(!wot_doc.to_ascii_lowercase().contains("grove"));

    let wot_no_work =
        render_rust_tool_doc_for_profile(&iface, CapProfile::WOT.without(CapProfile::WORK));
    for snippet in ["`cx.vc`", "### `Vc`", "### `VcRepo`", "### `VcTree`"] {
        assert!(
            wot_no_work.contains(snippet),
            "wot-no-work doc missing `{snippet}`"
        );
    }
    for omitted in [
        "`cx.repo`",
        "`cx.work`",
        "### `Dir`",
        "### `FileCap`",
        "### `Metadata`",
        "### `DirEntry`",
    ] {
        assert!(
            !wot_no_work.contains(omitted),
            "wot-no-work doc unexpectedly contained `{omitted}`"
        );
    }
}

#[test]
fn render_tool_doc_for_profile_wot_ro_omits_write_methods_and_types() {
    let cx_path = workspace_root().join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path).expect("parse cx.rs");

    let wot_ro = render_rust_tool_doc_for_profile(&iface, CapProfile::WOT_RO);
    assert!(wot_ro.contains("Profile: `wot-ro`"));
    for snippet in [
        "`cx.vc`",
        "### `VcTree`",
        "pub async fn read(&self, p: &str) -> Result<Vec<u8>>",
        "### `VcDirEntry`",
        "### `VcMetadata`",
        "### `SearchHit`",
        "### `LogEntry`",
        "### `BlameLine`",
        "### `Diagnostic`",
        "### `CheckRun`",
        "### `ChangeStatus`",
    ] {
        assert!(wot_ro.contains(snippet), "wot-ro doc missing `{snippet}`");
    }
    for omitted in [
        "| `cx.repo` |",
        "pub async fn commit(",
        "pub async fn submit(",
        "VcEdit",
        "CommitReq",
        "RevisionRef",
        "SubmitStatus",
    ] {
        assert!(
            !wot_ro.contains(omitted),
            "wot-ro doc unexpectedly contained `{omitted}`"
        );
    }
}

#[test]
fn render_tool_doc_for_profile_local_omits_vc_surface() {
    let cx_path = workspace_root().join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path).expect("parse cx.rs");

    let local = render_rust_tool_doc_for_profile(&iface, CapProfile::LOCAL);
    assert!(local.contains("Profile: `local`"));
    for snippet in [
        "`cx.repo`",
        "`cx.work`",
        "### `Dir`",
        "### `FileCap`",
        "### `Metadata`",
        "### `DirEntry`",
        "### `Agents`",
        "### `Task`",
        "### `Grant`",
        "### `AgentHandle`",
        "### `Report`",
        "### `Judge`",
        "### `JudgeQuestion`",
        "### `JudgeAnswer`",
        "### `JudgeResponse`",
        "### `CommandCheckMetadata`",
        "### `CommandCheckResult`",
        "### `Exec`",
        "### `ExecOpts`",
        "### `ExecResult`",
        "### `Transcript`",
        "### `TranscriptTurn`",
        "### `TranscriptProposeResult`",
        "### `TranscriptStats`",
        "### `Clock`",
        "### `Rand`",
    ] {
        assert!(local.contains(snippet), "local doc missing `{snippet}`");
    }
    for omitted in [
        "`cx.vc`",
        "### `Vc`",
        "`Vc`",
        "VcRepo",
        "VcTree",
        "VcDirEntry",
        "VcMetadata",
        "SearchHit",
        "LogEntry",
        "BlameLine",
        "Diagnostic",
        "VcEdit",
        "CommitReq",
        "RevisionRef",
        "CheckRun",
        "SubmitStatus",
        "ChangeStatus",
    ] {
        assert!(
            !local.contains(omitted),
            "local doc unexpectedly contained `{omitted}`"
        );
    }
}

#[test]
fn render_tool_doc_for_profile_pure_and_none() {
    let cx_path = workspace_root().join(CX_SOURCE_REL_PATH);
    let iface = parse_cx_file(&cx_path).expect("parse cx.rs");

    let all = render_rust_tool_doc_for_profile(&iface, CapProfile::ALL);
    let wot = render_rust_tool_doc_for_profile(&iface, CapProfile::WOT);
    let pure = render_rust_tool_doc_for_profile(&iface, CapProfile::PURE);

    assert!(pure.contains("Profile: `pure`"));
    assert!(pure.len() < wot.len());
    assert!(pure.len() < all.len());

    for snippet in [
        "`cx.clock`",
        "`cx.rand`",
        "### `Clock`",
        "### `Rand`",
        "pub async fn join_all",
        "pub async fn join_any",
    ] {
        assert!(pure.contains(snippet), "pure doc missing `{snippet}`");
    }
    for omitted in [
        "`cx.vc`",
        "`cx.repo`",
        "`cx.work`",
        "`cx.agents`",
        "`cx.judge`",
        "`cx.exec`",
        "`cx.transcript`",
        "Dispatches `agents.join_all`",
        "Dispatches `agents.join_any`",
        "## Companion Types",
        "### `Dir`",
        "### `FileCap`",
        "### `Agents`",
        "### `AgentHandle`",
        "### `Report`",
        "### `Task`",
        "### `Grant`",
        "### `Judge`",
        "### `JudgeQuestion`",
        "### `JudgeAnswer`",
        "### `JudgeResponse`",
        "### `CommandCheckMetadata`",
        "### `CommandCheckResult`",
        "### `Exec`",
        "### `ExecOpts`",
        "### `ExecResult`",
        "### `Transcript`",
        "### `TranscriptTurn`",
        "### `TranscriptProposeResult`",
        "### `TranscriptStats`",
        "### `Vc`",
        "### `VcRepo`",
        "### `VcTree`",
        "### `Metadata`",
        "### `DirEntry`",
        "### `VcDirEntry`",
        "### `VcEdit`",
        "### `CommitReq`",
    ] {
        assert!(
            !pure.contains(omitted),
            "pure doc unexpectedly contained `{omitted}`"
        );
    }

    let none = render_rust_tool_doc_for_profile(&iface, CapProfile::NONE);
    assert!(none.contains("Profile: `none`"));
    assert!(none.contains("_No `Cx` root capabilities are enabled in this profile._"));
    assert!(none.len() < pure.len());
    for omitted in [
        "## Free Async Functions",
        "## Capability Types",
        "## Companion Types",
        "`cx.clock`",
        "`cx.rand`",
    ] {
        assert!(
            !none.contains(omitted),
            "none doc unexpectedly contained `{omitted}`"
        );
    }
}

#[test]
fn real_workspace_generated_artifacts_are_up_to_date() {
    let stale = check_up_to_date(&workspace_root()).expect("check real workspace");
    assert!(
        stale.is_empty(),
        "real workspace generated files are out of date: {stale:?}"
    );
}

#[test]
fn rejects_unknown_cx_field_routing_and_syntax_errors() {
    let temp = TempDir::new().unwrap();
    let bad_cx = temp.path().join("bad_cx.rs");
    fs::write(
        &bad_cx,
        r#"
pub struct UnknownCap;
pub struct Cx {
    pub unknown_cap: UnknownCap,
}
"#,
    )
    .unwrap();
    let err = parse_cx_file(&bad_cx).unwrap_err();
    assert!(err.to_string().contains("unknown Cx capability field"));

    let syntax_err_file = temp.path().join("syntax_err.rs");
    fs::write(&syntax_err_file, "pub struct Cx { ::: }").unwrap();
    let parse_err = parse_cx_file(&syntax_err_file).unwrap_err();
    assert!(parse_err.to_string().contains("failed to parse"));
}

#[test]
fn wire_methods_block_splices_cleanly_without_clobbering_surrounding_docs() {
    let temp = setup_temp_workspace();
    let root = temp.path();

    let wire_path = root.join(WIRE_PROTOCOL_REL_PATH);
    fs::create_dir_all(wire_path.parent().unwrap()).unwrap();
    let prefix = "# Custom Header\n\nPreserved top prose.\n\n## 7. Host Call Methods\n\n";
    let suffix = "\n\n## 8. Appendix\n\nPreserved footer prose.\n";
    let initial_wire = format!(
        "{prefix}{WIRE_METHODS_BEGIN_MARKER}\nstale table\n{WIRE_METHODS_END_MARKER}{suffix}"
    );
    fs::write(&wire_path, &initial_wire).unwrap();

    // First generate_all heals the delimited block while leaving prefix & suffix untouched.
    generate_all(root).expect("generate with existing wire-protocol.md");
    assert!(check_up_to_date(root).unwrap().is_empty());

    let updated_wire = fs::read_to_string(&wire_path).unwrap();
    assert!(updated_wire.starts_with(prefix), "prefix was altered");
    assert!(updated_wire.ends_with(suffix), "suffix was altered");

    // Verify all 53 dispatch methods from cx.rs appear in the rendered table.
    let iface = parse_cx_file(&root.join(CX_SOURCE_REL_PATH)).unwrap();
    let specs = iface.dispatch_specs().unwrap();
    let block = render_wire_methods_block(&iface).unwrap();
    for spec in &specs {
        for method in &spec.methods {
            let needle = format!("| `{}.{}` | `{}` |", spec.capability, method, spec.routing.as_str());
            assert!(
                block.contains(&needle),
                "wire table missing row prefix `{needle}`"
            );
        }
    }
    assert!(block.contains("`vc.read`"));
    assert!(block.contains("`agents.join_all`"));
    assert!(block.contains("bytes_in_payload: true"));

    // Mutating inside the delimited block makes check_up_to_date flag ONLY wire-protocol.md.
    let stale_wire = updated_wire.replace("`vc.read`", "`vc.tampered`");
    fs::write(&wire_path, stale_wire).unwrap();
    let stale = check_up_to_date(root).unwrap();
    assert_eq!(stale, vec![wire_path.clone()]);

    // Unmatched marker is rejected as a schema error instead of clobbering the file.
    let err = splice_wire_methods_doc(Some(WIRE_METHODS_BEGIN_MARKER), &block).unwrap_err();
    assert!(err.to_string().contains("unmatched"));
    let inv_err = splice_wire_methods_doc(
        Some(&format!("{WIRE_METHODS_END_MARKER}\n{WIRE_METHODS_BEGIN_MARKER}")),
        &block,
    )
    .unwrap_err();
    assert!(inv_err.to_string().contains("precedes"));
}
