#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use serde_json::{Value as JsonValue, json};
use tempfile::TempDir;
use tine_host::frame::{FrameLimits, RawFrame};
use tine_host::overlay::{FsBlobStore, MemoryBlobStore, hydrate_vc_replay_log};
use tine_host::server::{HostServer, HostServerConfig, VcGrantConfig};
use tine_snap::{sign_snapshot, verify_snapshot};
use tine_std::error::TineError;
use tine_std::host::{HostCallLog, ReplayHost};
use tine_vm::{Vm, VmLimits, VmOutcome};

fn make_vc_server_cfg(
    blob_store_dir: Option<PathBuf>,
    vc_replay_by_object_id: bool,
) -> HostServerConfig {
    HostServerConfig {
        frame_limits: FrameLimits::default(),
        blob_store_dir,
        vc_replay_by_object_id,
        ..HostServerConfig::default()
    }
}

fn compile_tine(source: &str) -> tine_bc::BcModule {
    let checked = tine_check::check_source(source, Default::default());
    assert!(
        !checked.has_errors(),
        "unexpected check errors:\n{}",
        checked.render("vc_test.rs")
    );
    tine_bc::compile_program(&checked.program).expect("bytecode compile")
}

/// Drives `srv` from `start` until `done`/`limit`/`error`, invoking `on_host_call` for every
/// brain-forwarded `host_call` frame.
fn drive_with_brain<F>(
    srv: &mut HostServer,
    mut current: RawFrame,
    mut on_host_call: F,
) -> (Vec<(String, String, JsonValue)>, RawFrame)
where
    F: FnMut(&str, &str, &JsonValue) -> JsonValue,
{
    let mut seen_calls = Vec::new();
    loop {
        match current.op() {
            Some("host_call") => {
                let sid = current.header["session_id"]
                    .as_str()
                    .expect("session_id")
                    .to_string();
                let cap = current.header["capability"]
                    .as_str()
                    .expect("capability")
                    .to_string();
                let method = current.header["method"]
                    .as_str()
                    .expect("method")
                    .to_string();
                let args = current.header["args"].clone();
                let reply = on_host_call(&cap, &method, &args);
                seen_calls.push((cap, method, args));
                let next = srv.handle_frame(&RawFrame::json(json!({
                    "op": "resume",
                    "session_id": sid,
                    "reply": reply,
                })));
                assert_eq!(next.len(), 1);
                current = next.into_iter().next().unwrap();
            }
            _ => return (seen_calls, current),
        }
    }
}

#[test]
fn vc_zero_workspace_sql_audit_example_and_read_apis() {
    let mut srv = HostServer::new(make_vc_server_cfg(None, false));

    // Verbatim §4.4 SQL-audit example with zero local workspace (`repo_dir: None, work_dir: None`).
    let sql_audit_src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?.read_only();
    let hits = tree.search(r"execute\(.*format!", None).await?;
    let mut handles = Vec::new();
    for h in &hits {
        let dir = h.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let grant = tree.subdir(dir).await?.read_only();
        let task = Task::new(format!("Check {}:{} for SQL injection", h.path, h.line_no))
            .budget_microusd(300_000)
            .grant(grant);
        handles.push(cx.agents.spawn(task).await?);
    }
    let reports = join_all(handles).await;
    println!(
        "{} of {} hits confirmed",
        reports.iter().filter(|r| matches!(r, Ok(x) if x.found())).count(),
        hits.len()
    );
    Ok(())
}
"#;

    let mut spawned_grants: Vec<JsonValue> = Vec::new();
    let mut agent_seq = 0usize;
    let first = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-sql-audit",
        "source": sql_audit_src,
        "grant": {
            "repo_dir": null,
            "work_dir": null,
            "vc": {
                "repos": ["billing"],
                "ro": ["."]
            }
        },
        "limits": {}
    })));
    assert_eq!(first.len(), 1);

    let (calls, done) = drive_with_brain(&mut srv, first.into_iter().next().unwrap(), |cap, method, args| {
        match (cap, method) {
            ("vc", "repo") => json!({ "ok": true, "value": { "writable": true } }),
            ("vc", "at") => json!({ "ok": true, "value": { "rev": "main@10", "writable": false } }),
            ("vc", "search") => json!({
                "ok": true,
                "value": [
                    { "path": "src/db/invoice.rs", "line_no": 42, "text": "db.execute(format!(\"SELECT {}\", id))" },
                    { "path": "src/api/ledger.rs", "line_no": 19, "text": "conn.execute(format!(\"DELETE {}\", q))" }
                ]
            }),
            ("vc", "subdir") => json!({ "ok": true, "value": { "writable": false } }),
            ("agents", "spawn") => {
                agent_seq += 1;
                if let Some(g) = args.get("grants") {
                    spawned_grants.push(g.clone());
                }
                json!({ "ok": true, "value": { "id": format!("child-{agent_seq}") } })
            }
            ("agents", "join_all") => json!({
                "ok": true,
                "value": [
                    { "found": true, "summary": "sqli confirmed", "text": "", "status": "ok", "ok": true, "data": null },
                    { "found": false, "summary": "safe", "text": "", "status": "ok", "ok": true, "data": null }
                ]
            }),
            other => panic!("unexpected brain call: {other:?}"),
        }
    });

    assert_eq!(done.op(), Some("done"), "unexpected outcome: {done:?}");
    assert_eq!(
        done.header["stdout"],
        "1 of 2 hits confirmed\n",
        "calls={calls:?}, replay_log={}",
        done.header["replay_log"]
    );
    assert_eq!(spawned_grants.len(), 2);
    assert_eq!(
        spawned_grants[0],
        json!([{
            "kind": "vc",
            "repo": "billing",
            "rev": "main@10",
            "root": "src/db",
            "writable": false
        }])
    );
    assert_eq!(
        spawned_grants[1],
        json!([{
            "kind": "vc",
            "repo": "billing",
            "rev": "main@10",
            "root": "src/api",
            "writable": false
        }])
    );
    assert!(calls.iter().all(|(cap, _, _)| cap == "vc" || cap == "agents"));

    // Verify full Phase 1 read/diff/log/blame/findings/status surface with zero mounted workspace.
    let phase1_src = r#"
use tine_std::prelude::*;

fn ascii(bs: &[u8]) -> String {
    let mut s = String::new();
    for b in bs {
        s.push(*b as char);
    }
    s
}

pub async fn run(cx: Cx) -> Result<()> {
    let repo = cx.vc.repo("billing").await?.read_only();
    let tree = repo.at("main@tip").await?;
    let sub = tree.subdir("src").await?;
    let raw = sub.read("mod.rs").await?;
    let entries = sub.list("").await?;
    let meta = sub.stat("mod.rs").await?;
    let diff = sub.diff("main@9", "main@10").await?;
    let log = sub.log(Some("mod.rs"), 5).await?;
    let blame = sub.blame("mod.rs").await?;
    let findings = sub.findings("chg-7").await?;
    let st = sub.status("chg-7").await?;
    println!(
        "{}|{}|{}|{}|{}|{}|{}|{}",
        ascii(&raw),
        entries.len(),
        meta.kind,
        diff.contains("@@"),
        log.len(),
        blame.len(),
        findings.len(),
        st.status
    );
    Ok(())
}
"#;
    let start2 = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-phase1-all",
        "source": phase1_src,
        "record_replay_log": true,
        "grant": {
            "repo_dir": null,
            "work_dir": null
        },
        "limits": {}
    })));
    let (_calls2, done2) = drive_with_brain(&mut srv, start2.into_iter().next().unwrap(), |cap, method, args| {
        assert_eq!(cap, "vc");
        match method {
            "repo" => json!({ "ok": true, "value": { "writable": true } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@10", "writable": false } }),
            "subdir" => {
                assert_eq!(args["path"], "src");
                json!({ "ok": true, "value": { "writable": false } })
            }
            "read" => {
                assert_eq!(args["path"], "src/mod.rs");
                json!({ "ok": true, "value": b"fn ok() {}".to_vec() })
            }
            "list" => {
                assert_eq!(args["path"], "src");
                json!({ "ok": true, "value": [{ "name": "mod.rs", "kind": "file", "size": 10 }] })
            }
            "stat" => {
                assert_eq!(args["path"], "src/mod.rs");
                json!({ "ok": true, "value": { "kind": "file", "size": 10, "executable": false } })
            }
            "diff" => {
                assert_eq!(args["a"], "main@9");
                assert_eq!(args["b"], "main@10");
                assert_eq!(args["root"], "src");
                json!({ "ok": true, "value": "@@ -1 +1 @@\n-old\n+new\n" })
            }
            "log" => json!({ "ok": true, "value": [{ "seq": 10, "rev": "rev:abc", "by": "alice", "desc": "fix", "ts": 1700 }] }),
            "blame" => json!({ "ok": true, "value": [{ "line_no": 1, "main_seq": 10, "rev": "rev:abc", "by": "alice" }] }),
            "findings" => json!({ "ok": true, "value": [{ "path": "src/mod.rs", "start_line": 1, "end_line": 1, "severity": "warning", "rule_id": "R1", "message": "warn" }] }),
            "status" => json!({ "ok": true, "value": { "status": "open", "rev_id": "rev:c1", "conflicts": [] } }),
            other => panic!("unexpected vc method {other}"),
        }
    });
    assert_eq!(done2.op(), Some("done"), "unexpected outcome: {done2:?}");
    assert_eq!(done2.header["stdout"], "fn ok() {}|1|file|true|1|1|1|open\n");

    // Verify deterministic bit-for-bit ReplayHost replay of Phase 1 log.
    let replay_log: HostCallLog =
        serde_json::from_value(done2.header["replay_log"].clone()).unwrap();
    let bc = compile_tine(phase1_src);
    let mut replay_vm = Vm::new(bc, false, VmLimits::default()).unwrap();
    let replay_host = ReplayHost::new(replay_log);
    let outcome = replay_vm.run_with_backend(&replay_host);
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, done2.header["stdout"].as_str().unwrap());
    assert!(replay_host.is_exhausted());
}

#[test]
fn vc_double_check_enforcement_handle_and_host_grant() {
    // 1. Unit check VcGrantConfig::attenuate rules.
    let parent = VcGrantConfig {
        repos: vec!["billing".into()],
        ro: vec!["src/billing".into()],
        rw: vec!["src/billing/fixes".into()],
        deny: vec!["src/billing/secrets".into()],
        ..Default::default()
    };
    let narrowed = parent
        .attenuate(&VcGrantConfig {
            repos: vec![],
            ro: vec!["src/billing/fixes".into()],
            rw: vec!["src/billing/fixes/sub".into()],
            deny: vec!["src/billing/fixes/sub/private".into()],
            ..Default::default()
        })
        .expect("narrowing attenuation should succeed");
    assert_eq!(narrowed.repos, vec!["billing"]);
    assert_eq!(
        narrowed.deny,
        vec!["src/billing/secrets", "src/billing/fixes/sub/private"]
    );
    assert!(
        parent
            .attenuate(&VcGrantConfig {
                repos: vec!["payroll".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&VcGrantConfig {
                ro: vec!["src/other".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&VcGrantConfig {
                rw: vec!["src/billing".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&VcGrantConfig {
                rw: vec!["src/billing/fixes/.wot".into()],
                ..Default::default()
            })
            .is_err()
    );
    assert!(
        parent
            .attenuate(&VcGrantConfig {
                ro: vec!["src/billing/secrets".into()],
                ..Default::default()
            })
            .is_err()
    );

    // 2. End-to-end HostServer enforcement: handle-level + VcGrantConfig host checks
    // refuse out-of-scope repos/paths, deny patterns, ro-vs-rw writes, and protected paths
    // BEFORE any `host_call` reaches the brain.
    let mut srv = HostServer::new(make_vc_server_cfg(None, false));

    let src = r#"
use tine_std::prelude::*;

fn ascii(bs: &[u8]) -> String {
    let mut s = String::new();
    for b in bs {
        s.push(*b as char);
    }
    s
}

pub async fn run(cx: Cx) -> Result<()> {
    let e_other_repo = cx.vc.repo("payroll").await.err().is_some();

    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let sub_ro = tree.subdir("src/billing").await?.read_only();
    let e_escape = sub_ro.subdir("../outside").await.is_err();
    let e_ro_commit = matches!(
        sub_ro.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: "x.rs".to_string(), content: Some(b"ok".to_vec()) }],
            description: "ro write".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_ro_submit = matches!(
        sub_ro.submit("chg-1", "rev:1", false).await,
        Err(TineError::PermissionDenied(_))
    );

    // Host VcGrantConfig refuses reading outside `ro` or inside `deny`, and refuses
    // writing to `ro`-only path or protected paths (`.wot/`, `.eh/`, `OWNERS`, `protected_paths`).
    let e_outside_ro = matches!(tree.read("other/file.rs").await, Err(TineError::PermissionDenied(_)));
    let e_subdir_out = matches!(tree.subdir("other").await, Err(TineError::PermissionDenied(_)));
    let e_denied = matches!(tree.read("src/billing/secrets/key.rs").await, Err(TineError::PermissionDenied(_)));
    let e_write_ro_only = matches!(
        tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: "src/billing/ro_only.rs".to_string(), content: Some(b"no".to_vec()) }],
            description: "write outside rw".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_prot_wot = matches!(
        tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: ".wot/config".to_string(), content: Some(b"no".to_vec()) }],
            description: "protected wot".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_prot_owners = matches!(
        tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: "src/billing/fixes/OWNERS".to_string(), content: Some(b"alice".to_vec()) }],
            description: "protected owners".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );
    let e_prot_eh = matches!(
        tree.commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-1".to_string(),
            expected_change_rev: "".to_string(),
            edits: vec![VcEdit { path: ".eh/policy.json".to_string(), content: None }],
            description: "protected eh".to_string(),
        }).await,
        Err(TineError::PermissionDenied(_))
    );

    // Valid read inside `ro` and valid commit inside `rw` reach the brain.
    let ok_bytes = sub_ro.read("ok.rs").await?;
    let ok_rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "chg-1".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: "src/billing/fixes/patch.rs".to_string(), content: Some(b"fixed".to_vec()) }],
        description: "allowed write".to_string(),
    }).await?;

    println!(
        "{},{},{},{},{},{},{},{},{},{},{},{},{}",
        e_other_repo,
        e_escape,
        e_ro_commit,
        e_ro_submit,
        e_outside_ro,
        e_subdir_out,
        e_denied,
        e_write_ro_only,
        e_prot_wot,
        e_prot_owners,
        e_prot_eh,
        ascii(&ok_bytes),
        ok_rev.rev_id
    );
    Ok(())
}
"#;

    let first = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-double-check",
        "source": src,
        "grant": {
            "vc": {
                "repos": ["billing"],
                "ro": ["src/billing"],
                "rw": ["src/billing/fixes"],
                "deny": ["src/billing/secrets"]
            }
        },
        "limits": {}
    })));
    let (calls, done) = drive_with_brain(&mut srv, first.into_iter().next().unwrap(), |cap, method, args| {
        assert_eq!(cap, "vc");
        match method {
            "repo" => {
                assert_eq!(args["repo"], "billing", "brain must never see payroll repo");
                json!({ "ok": true, "value": { "writable": true } })
            }
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": true } }),
            "subdir" => {
                assert_eq!(args["path"], "src/billing");
                json!({ "ok": true, "value": { "writable": true } })
            }
            "read" => {
                assert_eq!(args["path"], "src/billing/ok.rs");
                json!({ "ok": true, "value": b"ok!".to_vec() })
            }
            "commit" => {
                assert_eq!(args["edits"][0]["path"], "src/billing/fixes/patch.rs");
                json!({ "ok": true, "value": { "change_id": "chg-1", "rev_id": "rev:99" } })
            }
            other => panic!("host failed to block disallowed vc.{other} before brain: {args:?}"),
        }
    });
    assert_eq!(done.op(), Some("done"), "unexpected outcome: {done:?}");
    assert_eq!(
        done.header["stdout"],
        "true,true,true,true,true,true,true,true,true,true,true,ok!,rev:99\n"
    );
    assert_eq!(calls.len(), 5);
}

#[test]
fn vc_wot_acl_denied_even_when_host_grant_allows() {
    let mut srv = HostServer::new(make_vc_server_cfg(None, false));

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    match tree.read("src/billing/payroll.rs").await {
        Err(TineError::PermissionDenied(msg)) => {
            println!("denied:{msg}");
        }
        other => panic!("expected PermissionDenied, got {other:?}"),
    }
    Ok(())
}
"#;

    let first = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-wot-acl",
        "source": src,
        "grant": {
            "vc": {
                "repos": ["billing"],
                "ro": ["src/billing"]
            }
        },
        "limits": {}
    })));
    let (calls, done) = drive_with_brain(&mut srv, first.into_iter().next().unwrap(), |cap, method, args| {
        assert_eq!(cap, "vc");
        match method {
            "repo" => json!({ "ok": true, "value": { "writable": false } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@5", "writable": false } }),
            "read" => {
                assert_eq!(args["path"], "src/billing/payroll.rs");
                // Host grant allowed `src/billing/payroll.rs`, so Wot's ACL check rejects it.
                json!({
                    "ok": false,
                    "error": {
                        "code": "acl_denied",
                        "message": "user lacks read ACL on src/billing/payroll.rs"
                    }
                })
            }
            other => panic!("unexpected vc.{other}"),
        }
    });
    assert_eq!(done.op(), Some("done"), "unexpected outcome: {done:?}");
    assert_eq!(
        done.header["stdout"],
        "denied:user lacks read ACL on src/billing/payroll.rs\n"
    );
    assert!(calls.iter().any(|(_, m, _)| m == "read"));
}

#[test]
fn vc_long_submit_hmac_snapshot_cross_server_restore_and_resume() {
    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let rev = tree.commit(CommitReq {
        base_rev: "main@tip".to_string(),
        change_id: "".to_string(),
        expected_change_rev: "".to_string(),
        edits: vec![VcEdit { path: "src/fix.rs".to_string(), content: Some(b"safe()".to_vec()) }],
        description: "sanitize sql".to_string(),
    }).await?;
    let chk = tree.check(&rev.change_id, true).await?;
    if !chk.passed {
        return Err(TineError::Rejected("check failed".to_string()));
    }
    let st = tree.submit(&rev.change_id, &rev.rev_id, false).await?;
    println!("{}@{:?}", st.state, st.main_seq);
    Ok(())
}
"#;

    let grant_json = json!({
        "vc": {
            "repos": ["billing"],
            "rw": ["src"]
        }
    });

    let mut srv1 = HostServer::new(make_vc_server_cfg(None, false));
    let mut cur = srv1
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "vc-submit-coord",
            "source": source,
            "grant": grant_json,
            "limits": {}
        })))
        .into_iter()
        .next()
        .unwrap();

    // Drive up to the `vc.submit` suspension, then snapshot instead of resuming immediately.
    loop {
        assert_eq!(cur.op(), Some("host_call"));
        let method = cur.header["method"].as_str().unwrap().to_string();
        if method == "submit" {
            assert_eq!(cur.header["args"]["change_id"], "chg-42");
            assert_eq!(cur.header["args"]["expected_rev"], "rev:c42");
            assert_eq!(cur.header["args"]["stack"], false);
            break;
        }
        let reply = match method.as_str() {
            "repo" => json!({ "ok": true, "value": { "writable": true } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@10", "writable": true } }),
            "commit" => json!({ "ok": true, "value": { "change_id": "chg-42", "rev_id": "rev:c42" } }),
            "check" => json!({ "ok": true, "value": { "passed": true, "action_result_ids": ["act-1"] } }),
            other => panic!("unexpected vc.{other}"),
        };
        cur = srv1
            .handle_frame(&RawFrame::json(json!({
                "op": "resume",
                "session_id": "vc-submit-coord",
                "reply": reply,
            })))
            .into_iter()
            .next()
            .unwrap();
    }

    let snap = srv1
        .handle_frame(&RawFrame::json(json!({
            "op": "snapshot",
            "session_id": "vc-submit-coord"
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(snap.op(), Some("snapshot"));
    let secret_key = b"brain-hmac-secret-key-vc";
    let hmac_tag = sign_snapshot(secret_key, &snap.payload);
    drop(srv1);

    // Brain restarts on a new HostServer, verifies HMAC tag, restores session, and delivers
    // Wot's `change_landed` event (`main_seq: 42`).
    assert!(verify_snapshot(secret_key, &snap.payload, &hmac_tag));
    let mut tampered = snap.payload.clone();
    tampered[0] ^= 0xff;
    assert!(!verify_snapshot(secret_key, &tampered, &hmac_tag));

    let mut srv2 = HostServer::new(make_vc_server_cfg(None, false));
    let restore_req = RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "vc-submit-coord-resumed",
            "source": source,
            "grant": grant_json,
            "limits": {},
            "clock_ms": snap.header["clock_ms"],
            "rng_state": snap.header["rng_state"],
            "replay_log": snap.header["replay_log"],
        }),
        snap.payload,
    );
    let resumed_call = srv2.handle_frame(&restore_req).into_iter().next().unwrap();
    assert_eq!(resumed_call.op(), Some("host_call"));
    assert_eq!(resumed_call.header["capability"], "vc");
    assert_eq!(resumed_call.header["method"], "submit");

    let done = srv2
        .handle_frame(&RawFrame::json(json!({
            "op": "resume",
            "session_id": "vc-submit-coord-resumed",
            "reply": { "ok": true, "value": { "state": "landed", "main_seq": 42 } }
        })))
        .into_iter()
        .next()
        .unwrap();
    assert_eq!(done.op(), Some("done"), "unexpected outcome: {done:?}");
    assert_eq!(done.header["stdout"], "landed@Some(42)\n");
}

#[test]
fn vc_replay_by_object_id_and_purged_not_found() {
    let tmp = TempDir::new().unwrap();
    let blob_dir = tmp.path().join("blobs");
    let payload_bytes = b"fn query() { sql(\"SELECT 1\") }\n".to_vec();
    let object_id = format!("blake3:{}", blake3::hash(&payload_bytes).to_hex());

    let src = r#"
use tine_std::prelude::*;

fn ascii(bs: &[u8]) -> String {
    let mut s = String::new();
    for b in bs {
        s.push(*b as char);
    }
    s
}

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let bytes = tree.read("src/query.rs").await?;
    println!("{}", ascii(&bytes));
    Ok(())
}
"#;

    let mut srv = HostServer::new(make_vc_server_cfg(Some(blob_dir.clone()), true));
    let first = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-oid-replay",
        "source": src,
        "grant": {},
        "limits": {}
    })));
    let (_calls, done) = drive_with_brain(&mut srv, first.into_iter().next().unwrap(), |cap, method, _| {
        assert_eq!(cap, "vc");
        match method {
            "repo" => json!({ "ok": true, "value": { "writable": false } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
            "read" => json!({
                "ok": true,
                "value": {
                    "object_id": object_id,
                    "bytes": payload_bytes
                }
            }),
            other => panic!("unexpected vc.{other}"),
        }
    });
    assert_eq!(done.op(), Some("done"), "unexpected outcome: {done:?}");
    assert_eq!(done.header["stdout"], "fn query() { sql(\"SELECT 1\") }\n\n");

    let log: HostCallLog = serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    let read_rec = log
        .records
        .iter()
        .find(|r| r.capability == "vc" && r.method == "read")
        .expect("vc.read record");
    let rec_val = read_rec.result.as_ref().expect("Ok read record");
    assert_eq!(rec_val["object_id"].as_str(), Some(object_id.as_str()));
    assert!(
        rec_val["bytes"].is_null(),
        "object-id replay mode must omit inline bytes from replay_log"
    );

    // Hydrate from FsBlobStore and verify bit-for-bit replay.
    let store = FsBlobStore::new(blob_dir.clone());
    let hydrated = hydrate_vc_replay_log(&log, &store).expect("hydrate should succeed");
    let bc = compile_tine(src);
    let mut replay_vm = Vm::new(bc, false, VmLimits::default()).unwrap();
    let replay_host = ReplayHost::new(hydrated);
    let outcome = replay_vm.run_with_backend(&replay_host);
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, done.header["stdout"].as_str().unwrap());
    assert!(replay_host.is_exhausted());

    // Simulate Wot object purge: delete blob shard from FsBlobStore -> hydration returns NotFound.
    for entry in fs::read_dir(&blob_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            fs::remove_dir_all(&p).unwrap();
        } else {
            fs::remove_file(&p).unwrap();
        }
    }
    let err = hydrate_vc_replay_log(&log, &store).expect_err("purged object must fail");
    assert!(matches!(err, TineError::NotFound(_)), "got {err:?}");
}

#[test]
fn vc_memory_limits_and_all_wot_error_codes() {
    let mut srv = HostServer::new(make_vc_server_cfg(None, false));

    // 1a. Oversized vc.read triggers `limit: memory` cleanly without host OOM.
    let read_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let _b = tree.read("big.bin").await?;
    Ok(())
}
"#;
    let first_r = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-mem-read",
        "source": read_src,
        "grant": {},
        "limits": { "max_memory_bytes": 16384 }
    })));
    let (_calls_r, lim_r) = drive_with_brain(&mut srv, first_r.into_iter().next().unwrap(), |_, method, _| {
        match method {
            "repo" => json!({ "ok": true, "value": { "writable": false } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
            "read" => json!({ "ok": true, "value": vec![65u8; 32768] }),
            other => panic!("unexpected {other}"),
        }
    });
    assert_eq!(lim_r.op(), Some("limit"));
    assert_eq!(lim_r.header["kind"], "mem_exhausted");

    // 1b. Oversized vc.search triggers `limit: memory` cleanly.
    let search_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let _hits = tree.search("foo", None).await?;
    Ok(())
}
"#;
    let first_s = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-mem-search",
        "source": search_src,
        "grant": {},
        "limits": { "max_memory_bytes": 16384 }
    })));
    let big_hits: Vec<JsonValue> = (0..500)
        .map(|i| json!({ "path": format!("src/f{i}.rs"), "line_no": i + 1, "text": "a]".repeat(64) }))
        .collect();
    let (_calls_s, lim_s) = drive_with_brain(&mut srv, first_s.into_iter().next().unwrap(), |_, method, _| {
        match method {
            "repo" => json!({ "ok": true, "value": { "writable": false } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
            "search" => json!({ "ok": true, "value": big_hits.clone() }),
            other => panic!("unexpected {other}"),
        }
    });
    assert_eq!(lim_s.op(), Some("limit"));
    assert_eq!(lim_s.header["kind"], "mem_exhausted");

    // 2. All 12 §5 Wot error codes map to exact TineError variants preserving Wot's message.
    let err_cases: &[(&str, &str)] = &[
        ("not_found", "NotFound"),
        ("purged", "NotFound"),
        ("acl_denied", "PermissionDenied"),
        ("grant_denied", "PermissionDenied"),
        ("cas_mismatch", "Conflict"),
        ("ambiguous_prefix", "Conflict"),
        ("check_failed", "Rejected"),
        ("owners_approval_missing", "Rejected"),
        ("waiting_on_parent", "Rejected"),
        ("size_limit_exceeded", "TooLarge"),
        ("brain_unreachable", "Unavailable"),
        ("unexpected_backend_fault", "Other"),
    ];

    let err_src = r#"
use tine_std::prelude::*;

fn tag_err(e: TineError) -> String {
    match e {
        TineError::NotFound(m) => format!("NotFound:{m}"),
        TineError::PermissionDenied(m) => format!("PermissionDenied:{m}"),
        TineError::Conflict(m) => format!("Conflict:{m}"),
        TineError::Rejected(m) => format!("Rejected:{m}"),
        TineError::TooLarge(m) => format!("TooLarge:{m}"),
        TineError::Unavailable(m) => format!("Unavailable:{m}"),
        TineError::Other(m) => format!("Other:{m}"),
        other => format!("Unexpected:{other:?}"),
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let paths = [
        "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11",
    ];
    for p in paths {
        let res = tree.read(p).await;
        match res {
            Err(e) => println!("{p}=>{}", tag_err(e)),
            Ok(_) => panic!("expected error for {p}"),
        }
    }
    Ok(())
}
"#;

    let mut code_map: BTreeMap<String, (&str, &str)> = BTreeMap::new();
    for (idx, (code, variant)) in err_cases.iter().enumerate() {
        code_map.insert(format!("{idx:02}"), (*code, *variant));
    }

    let first_e = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vc-wot-errors",
        "source": err_src,
        "grant": {},
        "limits": {}
    })));
    let (_calls_e, done_e) = drive_with_brain(&mut srv, first_e.into_iter().next().unwrap(), |_, method, args| {
        match method {
            "repo" => json!({ "ok": true, "value": { "writable": false } }),
            "at" => json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
            "read" => {
                let p = args["path"].as_str().unwrap();
                let (code, _) = code_map[p];
                json!({
                    "ok": false,
                    "error": {
                        "code": code,
                        "message": format!("wot-{code}-msg")
                    }
                })
            }
            other => panic!("unexpected {other}"),
        }
    });
    assert_eq!(done_e.op(), Some("done"), "unexpected outcome: {done_e:?}");
    let expected_lines: Vec<String> = err_cases
        .iter()
        .enumerate()
        .map(|(i, (code, variant))| format!("{i:02}=>{variant}:wot-{code}-msg"))
        .collect();
    assert_eq!(
        done_e.header["stdout"],
        format!("{}\n", expected_lines.join("\n"))
    );
}

#[test]
fn vc_read_raw_payload_records_compact_b64_without_array_bloat() {
    // 64 KiB binary payload covering all 0..=255 byte values.
    let payload: Vec<u8> = (0..65_536).map(|i| (i % 256) as u8).collect();
    let expected_oid = format!("blake3:{}", blake3::hash(&payload).to_hex());

    let src = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let tree = cx.vc.repo("billing").await?.at("main@tip").await?;
    let bytes = tree.read("artifact.bin").await?;
    let mut xor_sum: u64 = 0;
    for b in &bytes {
        xor_sum = xor_sum.wrapping_add(*b as u64);
    }
    println!("len={} sum={} first={} last={}", bytes.len(), xor_sum, bytes[0], bytes[bytes.len() - 1]);
    Ok(())
}
"#;

    // vc_replay_by_object_id = false, record_replay_log = true
    let mut srv = HostServer::new(make_vc_server_cfg(None, false));
    let mut cur = srv
        .handle_frame(&RawFrame::json(json!({
            "op": "start",
            "session_id": "vc-raw-b64",
            "source": src,
            "grant": {},
            "limits": {
                "max_fuel": 50_000_000,
                "max_memory_bytes": 16 * 1024 * 1024
            },
            "record_replay_log": true
        })))
        .into_iter()
        .next()
        .unwrap();

    let done = loop {
        match cur.op() {
            Some("host_call") => {
                let sid = cur.header["session_id"].as_str().unwrap().to_string();
                let method = cur.header["method"].as_str().unwrap();
                let (reply_hdr, reply_payload) = match method {
                    "repo" => (json!({ "ok": true, "value": { "writable": false } }), Vec::new()),
                    "at" => (
                        json!({ "ok": true, "value": { "rev": "main@1", "writable": false } }),
                        Vec::new(),
                    ),
                    "read" => (
                        json!({
                            "ok": true,
                            "value": {
                                "bytes_in_payload": true,
                                "object_id": expected_oid
                            }
                        }),
                        payload.clone(),
                    ),
                    other => panic!("unexpected vc.{other}"),
                };
                cur = srv
                    .handle_frame(&RawFrame::new(
                        json!({
                            "op": "resume",
                            "session_id": sid,
                            "reply": reply_hdr,
                        }),
                        reply_payload,
                    ))
                    .into_iter()
                    .next()
                    .unwrap();
            }
            Some("done") => break cur,
            other => panic!("unexpected frame {other:?}: {cur:?}"),
        }
    };

    let expected_sum: u64 = payload.iter().map(|&b| u64::from(b)).sum();
    let expected_stdout = format!("len=65536 sum={expected_sum} first=0 last=255\n");
    assert_eq!(done.header["stdout"], expected_stdout);

    // Recorded `vc.read` must store compact `bytes_b64` string and omit per-byte JSON `bytes` array!
    let log: HostCallLog = serde_json::from_value(done.header["replay_log"].clone()).unwrap();
    let read_rec = log
        .records
        .iter()
        .find(|r| r.capability == "vc" && r.method == "read")
        .expect("vc.read record");
    let rec_val = read_rec.result.as_ref().expect("Ok read record");
    assert_eq!(rec_val["object_id"].as_str(), Some(expected_oid.as_str()));
    assert!(
        rec_val["bytes"].is_null(),
        "binary vc.read replay_log must not expand into JSON integer `bytes` array"
    );
    let b64 = rec_val["bytes_b64"]
        .as_str()
        .expect("vc.read replay_log must store compact `bytes_b64` string");
    assert_eq!(
        tine_std::reply_schema::decode_base64(b64).unwrap(),
        payload
    );

    // `hydrate_vc_replay_log` must treat already-inlined `bytes_b64` entries as a no-op even on an empty store.
    let empty_store = MemoryBlobStore::new();
    let hydrated = hydrate_vc_replay_log(&log, &empty_store).unwrap();
    assert_eq!(hydrated, log);

    // Verify self-contained `ReplayHost` replays bit-for-bit without hitting any external host or blob store.
    let bc = compile_tine(src);
    let mut replay_vm = Vm::new(
        bc,
        false,
        VmLimits {
            max_fuel: 50_000_000,
            max_memory_bytes: 16 * 1024 * 1024,
            ..VmLimits::default()
        },
    )
    .unwrap();
    let replay_host = ReplayHost::new(hydrated);
    let outcome = replay_vm.run_with_backend(&replay_host);
    assert!(matches!(outcome, VmOutcome::Finished(_)));
    assert_eq!(replay_vm.stdout, expected_stdout);
    assert!(replay_host.is_exhausted());
}
