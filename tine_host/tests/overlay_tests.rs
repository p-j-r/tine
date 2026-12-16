#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::json;
use tempfile::TempDir;
use tine_host::frame::{FrameCodec, FrameLimits, RawFrame};
use tine_host::local_caps::{FsGrantConfig, LocalCaps, LocalCapsConfig};
use tine_host::overlay::{
    BLAKE3_PREFIX, CommitOptions, FsBlobStore, MemoryBlobStore, OVERLAY_MANIFEST_VERSION,
    OverlayBlobStore, OverlayDiffEntry, OverlayEntry, OverlayFs, OverlayManifest,
    OverlayRestoreError, commit_manifest_to, commit_manifest_to_with_options, compute_tree_hash,
    path_touches_vcs_metadata, validate_blake3_hash,
};
use tine_host::server::{HostServer, HostServerConfig};
use tine_std::error::TineError;
use tine_std::host::HostRequest;
use tine_std::json::Value as TineJsonValue;

fn make_server_cfg(blob_store_dir: Option<PathBuf>) -> HostServerConfig {
    HostServerConfig {
        frame_limits: FrameLimits::default(),
        blob_store_dir,
        vc_replay_by_object_id: false,
        ..HostServerConfig::default()
    }
}

fn req(cap: &str, method: &str, args: serde_json::Value) -> HostRequest {
    HostRequest {
        capability: cap.to_string(),
        method: method.to_string(),
        args: TineJsonValue::from_serde_json(args),
    }
}

#[test]
fn overlay_cow_isolation_and_complete_fs_ops() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(repo_dir.join("src/nested")).unwrap();
    fs::write(repo_dir.join("README.md"), "# base\n").unwrap();
    fs::write(repo_dir.join("src/lib.rs"), "pub fn v() -> i64 { 1 }\n").unwrap();
    fs::write(repo_dir.join("src/nested/old.txt"), "old-content").unwrap();
    fs::write(repo_dir.join("remove_me.txt"), "gone soon").unwrap();

    let orig_hash = compute_tree_hash(&repo_dir).unwrap();
    let store = Arc::new(MemoryBlobStore::new());
    let overlay = OverlayFs::new(&repo_dir, store, 1024 * 1024, 256, true).unwrap();

    let mut caps = LocalCaps::new(LocalCapsConfig {
        repo_root: Some(repo_dir.clone()),
        ..LocalCapsConfig::default()
    })
    .unwrap()
    .with_work_overlay(overlay);

    // Read base file via cx.work
    let readme = caps
        .dispatch(&req("work", "read_to_string", json!({"path": "README.md"})))
        .unwrap();
    assert_eq!(readme.as_str(), Some("# base\n"));

    // Overwrite base file + create new virtual directory & binary file
    caps.dispatch(&req(
        "work",
        "write",
        json!({"path": "src/lib.rs", "contents": "pub fn v() -> i64 { 2 }\n"}),
    ))
    .unwrap();
    caps.dispatch(&req("work", "create_dir_all", json!({"path": "virtual/sub"})))
        .unwrap();
    caps.dispatch(&req(
        "work",
        "write_bytes",
        json!({"path": "virtual/sub/bin.dat", "bytes": [0, 1, 255, 42]}),
    ))
    .unwrap();

    let bin_val = caps
        .dispatch(&req("work", "read", json!({"path": "virtual/sub/bin.dat"})))
        .unwrap();
    let bytes: Vec<i64> = bin_val
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_i64().unwrap())
        .collect();
    assert_eq!(bytes, vec![0, 1, 255, 42]);

    // Metadata + exists + file + subdir on virtual dir
    let meta_file = caps
        .dispatch(&req("work", "metadata", json!({"path": "virtual/sub/bin.dat"})))
        .unwrap();
    assert_eq!(meta_file["is_file"].as_bool(), Some(true));
    assert_eq!(meta_file["is_dir"].as_bool(), Some(false));
    assert_eq!(meta_file["len"].as_i64(), Some(4));

    let meta_dir = caps
        .dispatch(&req("work", "metadata", json!({"path": "virtual/sub"})))
        .unwrap();
    assert_eq!(meta_dir["is_file"].as_bool(), Some(false));
    assert_eq!(meta_dir["is_dir"].as_bool(), Some(true));

    let vsub = caps
        .dispatch(&req("work", "subdir", json!({"path": "virtual/sub"})))
        .unwrap();
    assert_eq!(vsub["root"].as_str(), Some("virtual/sub"));
    assert_eq!(vsub["writable"].as_bool(), Some(true));

    let bin_via_sub = caps
        .dispatch(&req(
            "work",
            "read",
            json!({"root": "virtual/sub", "path": "virtual/sub/bin.dat"}),
        ))
        .unwrap();
    assert_eq!(bin_via_sub, bin_val);

    let fhandle = caps
        .dispatch(&req("work", "file", json!({"path": "src/lib.rs"})))
        .unwrap();
    assert_eq!(fhandle["writable"].as_bool(), Some(true));

    // Delete a base file
    caps.dispatch(&req(
        "work",
        "remove_file",
        json!({"path": "remove_me.txt"}),
    ))
    .unwrap();
    assert_eq!(
        caps.dispatch(&req("work", "exists", json!({"path": "remove_me.txt"})))
            .unwrap()
            .as_bool(),
        Some(false)
    );
    assert!(matches!(
        caps.dispatch(&req(
            "work",
            "read_to_string",
            json!({"path": "remove_me.txt"})
        )),
        Err(TineError::NotFound(_))
    ));

    // Rename single file (base -> overlay) and rename whole directory (base + overlay)
    caps.dispatch(&req(
        "work",
        "rename",
        json!({"from": "src/nested/old.txt", "to": "src/nested/moved.txt"}),
    ))
    .unwrap();
    assert_eq!(
        caps.dispatch(&req(
            "work",
            "read_to_string",
            json!({"path": "src/nested/moved.txt"})
        ))
        .unwrap()
        .as_str(),
        Some("old-content")
    );
    assert_eq!(
        caps.dispatch(&req("work", "exists", json!({"path": "src/nested/old.txt"})))
            .unwrap()
            .as_bool(),
        Some(false)
    );

    caps.dispatch(&req(
        "work",
        "rename",
        json!({"from": "virtual", "to": "moved_virtual"}),
    ))
    .unwrap();
    assert_eq!(
        caps.dispatch(&req("work", "exists", json!({"path": "virtual"})))
            .unwrap()
            .as_bool(),
        Some(false)
    );
    assert_eq!(
        caps.dispatch(&req(
            "work",
            "exists",
            json!({"path": "moved_virtual/sub/bin.dat"})
        ))
        .unwrap()
        .as_bool(),
        Some(true)
    );

    // read_dir merged & sorted
    let root_entries = caps
        .dispatch(&req("work", "read_dir", json!({"path": "."})))
        .unwrap();
    let names: Vec<String> = root_entries
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names, vec!["README.md", "moved_virtual", "src"]);

    // glob merged & sorted (and narrowed root)
    let all_rs = caps
        .dispatch(&req("work", "glob", json!({"pattern": "**/*"})))
        .unwrap();
    let all_paths: Vec<String> = all_rs
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        all_paths,
        vec![
            "README.md",
            "moved_virtual/sub/bin.dat",
            "src/lib.rs",
            "src/nested/moved.txt",
        ]
    );
    let src_glob = caps
        .dispatch(&req(
            "work",
            "glob",
            json!({"root": "src/nested", "pattern": "*.txt"}),
        ))
        .unwrap();
    assert_eq!(src_glob.as_array().unwrap().len(), 1);
    assert_eq!(
        src_glob.as_array().unwrap()[0].as_str(),
        Some("src/nested/moved.txt")
    );

    // Base repo_dir MUST remain completely untouched!
    assert_eq!(compute_tree_hash(&repo_dir).unwrap(), orig_hash);
    assert_eq!(
        fs::read_to_string(repo_dir.join("src/lib.rs")).unwrap(),
        "pub fn v() -> i64 { 1 }\n"
    );
    assert!(repo_dir.join("remove_me.txt").is_file());
    assert!(!repo_dir.join("moved_virtual").exists());
}

#[test]
fn overlay_create_then_delete_and_delete_then_recreate() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    fs::create_dir_all(base_dir.join("sub")).unwrap();
    fs::write(base_dir.join("sub/base.txt"), "base-data").unwrap();
    fs::write(base_dir.join("flat.txt"), "flat-data").unwrap();

    let store = Arc::new(MemoryBlobStore::new());
    let mut ov = OverlayFs::new(&base_dir, store, 1024 * 1024, 128, true).unwrap();

    // 1. Create virtual-only file, then delete it -> bytes reclaimed and NO tombstone emitted!
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "ephemeral.txt", "contents": "123456"})),
    )
    .unwrap();
    assert_eq!(ov.total_bytes(), 6);
    ov.handle_fs(
        "remove_file",
        &TineJsonValue::from_serde_json(json!({"path": "ephemeral.txt"})),
    )
    .unwrap();
    assert_eq!(ov.total_bytes(), 0);
    assert!(ov.manifest().entries.is_empty());
    assert!(ov.diff().unwrap().is_empty());

    // 2. Delete base file -> Tombstone + Deleted diff -> recreate with new bytes -> Modified diff!
    ov.handle_fs(
        "remove_file",
        &TineJsonValue::from_serde_json(json!({"path": "sub/base.txt"})),
    )
    .unwrap();
    assert!(matches!(
        ov.manifest().entries.get("sub/base.txt"),
        Some(OverlayEntry::Tombstone)
    ));
    assert_eq!(
        ov.diff().unwrap(),
        vec![OverlayDiffEntry::Deleted {
            path: "sub/base.txt".to_string()
        }]
    );

    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "sub/base.txt", "contents": "reborn"})),
    )
    .unwrap();
    assert_eq!(
        ov.handle_fs(
            "read_to_string",
            &TineJsonValue::from_serde_json(json!({"path": "sub/base.txt"}))
        )
        .unwrap()
        .as_str(),
        Some("reborn")
    );
    assert!(matches!(
        ov.diff().unwrap().as_slice(),
        [OverlayDiffEntry::Modified { path, len: 6, .. }] if path == "sub/base.txt"
    ));

    // 3. Delete base file `flat.txt`, create dir at `flat.txt`, write child under `flat.txt/child.txt`
    ov.handle_fs(
        "remove_file",
        &TineJsonValue::from_serde_json(json!({"path": "flat.txt"})),
    )
    .unwrap();
    ov.handle_fs(
        "create_dir_all",
        &TineJsonValue::from_serde_json(json!({"path": "flat.txt"})),
    )
    .unwrap();
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "flat.txt/child.txt", "contents": "ok"})),
    )
    .unwrap();
    assert_eq!(
        ov.handle_fs(
            "read_to_string",
            &TineJsonValue::from_serde_json(json!({"path": "flat.txt/child.txt"}))
        )
        .unwrap()
        .as_str(),
        Some("ok")
    );
}

#[test]
fn fs_blob_store_deduplication_and_tamper_detection() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    let store_dir = tmp.path().join("blobs");
    fs::create_dir_all(&base_dir).unwrap();

    let store = Arc::new(FsBlobStore::new(store_dir.clone()));
    let mut ov = OverlayFs::new(&base_dir, store.clone(), 1024 * 1024, 128, true).unwrap();

    let payload = "identical-content-across-files";
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "a.txt", "contents": payload})),
    )
    .unwrap();
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "dir/b.txt", "contents": payload})),
    )
    .unwrap();

    let manifest = ov.manifest();
    let hash_a = match &manifest.entries["a.txt"] {
        OverlayEntry::File { hash, .. } => hash.clone(),
        other => panic!("expected file entry, got {other:?}"),
    };
    let hash_b = match &manifest.entries["dir/b.txt"] {
        OverlayEntry::File { hash, .. } => hash.clone(),
        other => panic!("expected file entry, got {other:?}"),
    };
    assert_eq!(hash_a, hash_b);

    // Verify only ONE sharded blob file exists in `store_dir`
    let mut blob_files = Vec::new();
    for shard in fs::read_dir(&store_dir).unwrap() {
        let shard = shard.unwrap();
        for f in fs::read_dir(shard.path()).unwrap() {
            blob_files.push(f.unwrap().path());
        }
    }
    assert_eq!(blob_files.len(), 1);
    assert!(validate_blake3_hash(&hash_a).is_ok());
    assert!(store.contains(&hash_a));

    // Traversal hash rejected
    assert!(matches!(
        validate_blake3_hash("blake3:../etc/passwd"),
        Err(TineError::InvalidInput(_))
    ));
    assert!(!store.contains("blake3:../etc/passwd"));

    // Corrupt blob on disk -> get / from_manifest / commit reject!
    fs::write(&blob_files[0], b"corrupted-payload").unwrap();
    assert!(matches!(store.get(&hash_a), Err(TineError::Io(_))));
    assert!(matches!(
        OverlayFs::from_manifest(&base_dir, store.clone(), manifest.clone(), 1024 * 1024, 128, true),
        Err(OverlayRestoreError::BlobMissing { path, hash, .. })
            if path == "a.txt" && hash == hash_a
    ));
    let commit_dir = tmp.path().join("commit_out");
    fs::create_dir_all(&commit_dir).unwrap();
    assert!(matches!(
        commit_manifest_to(store.as_ref(), &manifest, &commit_dir),
        Err(TineError::Io(_))
    ));
}

#[test]
fn overlay_enforces_max_bytes_and_max_entries_before_writing_blobs() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    let store_dir = tmp.path().join("blobs");
    fs::create_dir_all(&base_dir).unwrap();

    let store = Arc::new(FsBlobStore::new(store_dir));
    let mut ov = OverlayFs::new(&base_dir, store.clone(), 16, 2, true).unwrap();

    // 10-byte write fits (total 10/16, entries 1/2)
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "a.txt", "contents": "0123456789"})),
    )
    .unwrap();
    assert_eq!(ov.total_bytes(), 10);

    // 7-byte new write would push total to 17 > 16 -> Limit error AND blob NOT written!
    let blocked_payload = b"1234567";
    let blocked_hash = format!("{BLAKE3_PREFIX}{}", blake3::hash(blocked_payload).to_hex());
    let err = ov
        .handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": "b.txt", "contents": "1234567"})),
        )
        .unwrap_err();
    assert!(matches!(err, TineError::Limit(_)));
    assert!(!store.contains(&blocked_hash));

    // Overwriting a.txt with 16 bytes fits because old 10 bytes are reclaimed first!
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "a.txt", "contents": "0123456789abcdef"})),
    )
    .unwrap();
    assert_eq!(ov.total_bytes(), 16);

    // 0-byte b.txt fits (entries 2/2)
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "b.txt", "contents": ""})),
    )
    .unwrap();

    // 3rd entry rejected by max_entries = 2
    let err_entries = ov
        .handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": "c.txt", "contents": ""})),
        )
        .unwrap_err();
    assert!(matches!(err_entries, TineError::Limit(_)));
}

#[cfg(unix)]
#[test]
fn overlay_rejects_traversal_narrowed_escape_and_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(base_dir.join("src")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(base_dir.join("src/ok.txt"), "ok").unwrap();
    fs::write(outside.join("secret.txt"), "top-secret").unwrap();
    symlink(&outside, base_dir.join("escape_link")).unwrap();

    let store = Arc::new(MemoryBlobStore::new());
    let mut ov = OverlayFs::new(&base_dir, store, 1024 * 1024, 128, true).unwrap();

    // Traversal, absolute, NUL, drive prefix
    for bad in ["../outside/secret.txt", "/etc/passwd", "a\0b", "C:foo"] {
        assert!(matches!(
            ov.handle_fs("read_to_string", &TineJsonValue::from_serde_json(json!({"path": bad}))),
            Err(TineError::PermissionDenied(_) | TineError::InvalidInput(_))
        ));
    }

    // Narrowed subdir escape
    assert!(matches!(
        ov.handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"root": "src", "path": "other.txt", "contents": "x"}))
        ),
        Err(TineError::PermissionDenied(_))
    ));

    // Symlink escape on read & write
    assert!(matches!(
        ov.handle_fs(
            "read_to_string",
            &TineJsonValue::from_serde_json(json!({"path": "escape_link/secret.txt"}))
        ),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        ov.handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": "escape_link/pwn.txt", "contents": "x"}))
        ),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(!outside.join("pwn.txt").exists());
}

#[test]
fn host_server_snapshot_restore_cross_server_and_overlay_commit() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let store_dir = tmp.path().join("blob_store");
    let commit_target = tmp.path().join("committed_tree");
    fs::create_dir_all(repo_dir.join("sub")).unwrap();
    fs::create_dir_all(&commit_target).unwrap();
    fs::write(repo_dir.join("config.json"), "{\"mode\":\"old\"}").unwrap();
    fs::write(repo_dir.join("sub/keep.txt"), "keep").unwrap();
    fs::write(repo_dir.join("drop.txt"), "drop-me").unwrap();
    // Seed commit_target with matching initial files so we can verify commit deletes drop.txt & writes deltas
    fs::create_dir_all(commit_target.join("sub")).unwrap();
    fs::write(commit_target.join("config.json"), "{\"mode\":\"old\"}").unwrap();
    fs::write(commit_target.join("sub/keep.txt"), "keep").unwrap();
    fs::write(commit_target.join("drop.txt"), "drop-me").unwrap();

    let orig_repo_hash = compute_tree_hash(&repo_dir).unwrap();

    let source = r#"
use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let orig = cx.work.read_to_string("config.json").await?;
    cx.work.write("config.json", "{\"mode\":\"new\"}").await?;
    cx.work.create_dir_all("out").await?;
    cx.work.write("out/modified.txt", &format!("prev={orig}")).await?;
    cx.work.remove_file("drop.txt").await?;

    let child = cx.agents.spawn(Task::new("pause-after-writes")).await?;
    let rep = cx.agents.wait(&child).await?;

    let cfg_after = cx.work.read_to_string("config.json").await?;
    let mod_after = cx.work.read_to_string("out/modified.txt").await?;
    let drop_exists = cx.work.exists("drop.txt").await?;
    let repo_cfg = cx.repo.read_to_string("config.json").await?;
    println!("cfg={cfg_after}|mod={mod_after}|drop={drop_exists}|repo={repo_cfg}|rep={}", rep.summary);
    Ok(())
}
"#;

    // Server #1: start -> mutates overlay -> pauses at agents.spawn -> snapshot
    let mut srv1 = HostServer::new(make_server_cfg(Some(store_dir.clone())));
    let mut codec = FrameCodec::default();
    let _welcome = srv1.handle_frame(&RawFrame::json(json!({"op": "hello"})));
    let _ = &mut codec;

    let r1 = srv1.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "s-ov-1",
        "source": source,
        "record_replay_log": true,
        "grant": {
            "repo_dir": repo_dir,
            "work_overlay": {
                "max_bytes": 1048576,
                "max_entries": 128,
                "verify_base_hash": true
            }
        },
        "limits": {}
    })));
    assert_eq!(r1[0].op(), Some("host_call"));
    assert_eq!(r1[0].header["capability"], "agents");
    assert_eq!(r1[0].header["method"], "spawn");

    // Resume spawn -> waits at agents.wait
    let r2 = srv1.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s-ov-1",
        "reply": { "ok": true, "value": { "id": "agent-99" } }
    })));
    assert_eq!(r2[0].op(), Some("host_call"));
    assert_eq!(r2[0].header["method"], "wait");

    // Snapshot! RawPayload stays pure tine_snap V2, work_overlay lives in header.
    let snap = srv1.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "s-ov-1"
    })));
    assert_eq!(snap.len(), 1);
    let snap_frame = &snap[0];
    assert_eq!(snap_frame.op(), Some("snapshot"));
    let meta = tine_snap::inspect(&snap_frame.payload).unwrap();
    assert_eq!(meta.version, tine_snap::LATEST_VERSION);
    let snap_manifest: OverlayManifest =
        serde_json::from_value(snap_frame.header["work_overlay"].clone()).unwrap();
    assert_eq!(snap_manifest.version, OVERLAY_MANIFEST_VERSION);
    assert_eq!(snap_manifest.base_tree_hash, orig_repo_hash);

    // Server #2 (fresh process simulation sharing `store_dir`): restore + resume + done + commit
    let mut srv2 = HostServer::new(make_server_cfg(Some(store_dir)));
    let restored = srv2.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "s-ov-2",
            "source": source,
            "grant": {
                "repo_dir": repo_dir,
                "work_overlay": {
                    "max_bytes": 1048576,
                    "max_entries": 128,
                    "verify_base_hash": true
                }
            },
            "limits": {},
            "clock_ms": snap_frame.header["clock_ms"],
            "rng_state": snap_frame.header["rng_state"],
            "replay_log": snap_frame.header["replay_log"],
            "work_overlay": snap_manifest,
        }),
        snap_frame.payload.clone(),
    ));
    assert_eq!(restored[0].op(), Some("host_call"));
    assert_eq!(restored[0].header["method"], "wait");

    let done = srv2.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "s-ov-2",
        "reply": {
            "ok": true,
            "value": {
                "found": true,
                "summary": "ok-from-agent",
                "text": "done",
                "status": "ok",
                "ok": true,
                "data": null
            }
        }
    })));
    assert_eq!(done[0].op(), Some("done"));
    let stdout = done[0].header["stdout"].as_str().unwrap();
    assert_eq!(
        stdout,
        "cfg={\"mode\":\"new\"}|mod=prev={\"mode\":\"old\"}|drop=false|repo={\"mode\":\"old\"}|rep=ok-from-agent\n"
    );

    let final_manifest: OverlayManifest =
        serde_json::from_value(done[0].header["work_overlay"].clone()).unwrap();
    let final_diff: Vec<OverlayDiffEntry> =
        serde_json::from_value(done[0].header["work_overlay_diff"].clone()).unwrap();
    assert_eq!(final_diff.len(), 4);

    // Materialize via `overlay_commit`
    let committed = srv2.handle_frame(&RawFrame::json(json!({
        "op": "overlay_commit",
        "manifest": final_manifest,
        "target_dir": commit_target,
    })));
    assert_eq!(committed[0].op(), Some("overlay_committed"));
    assert_eq!(committed[0].header["files_written"], 2);
    assert_eq!(committed[0].header["files_removed"], 1);
    assert_eq!(committed[0].header["dirs_created"], 1);

    assert_eq!(
        fs::read_to_string(commit_target.join("config.json")).unwrap(),
        "{\"mode\":\"new\"}"
    );
    assert_eq!(
        fs::read_to_string(commit_target.join("out/modified.txt")).unwrap(),
        "prev={\"mode\":\"old\"}"
    );
    assert!(!commit_target.join("drop.txt").exists());
    assert_eq!(
        fs::read_to_string(commit_target.join("sub/keep.txt")).unwrap(),
        "keep"
    );

    // Original repo_dir completely untouched!
    assert_eq!(compute_tree_hash(&repo_dir).unwrap(), orig_repo_hash);
}

#[test]
fn host_server_rejects_base_drift_and_missing_blobs_on_restore() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    let store_dir = tmp.path().join("blob_store");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::write(repo_dir.join("a.txt"), "v1").unwrap();

    let source = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    cx.work.write("a.txt", "v2-dirty").await?;
    let _c = cx.agents.spawn(Task::new("pause")).await?;
    Ok(())
}
"#;

    let mut srv1 = HostServer::new(make_server_cfg(Some(store_dir.clone())));
    let r1 = srv1.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "drift-1",
        "source": source,
        "grant": {
            "repo_dir": repo_dir,
            "work_overlay": {}
        },
        "limits": {}
    })));
    assert_eq!(r1[0].op(), Some("host_call"));

    let snap = srv1.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "drift-1"
    })));
    let snap_frame = &snap[0];
    let manifest: OverlayManifest =
        serde_json::from_value(snap_frame.header["work_overlay"].clone()).unwrap();

    // Case 1: Empty MemoryBlobStore server -> missing blob rejected!
    let mut srv_no_blobs = HostServer::new(make_server_cfg(None));
    let missing_res = srv_no_blobs.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "missing-1",
            "source": source,
            "grant": { "repo_dir": repo_dir, "work_overlay": {} },
            "limits": {},
            "clock_ms": snap_frame.header["clock_ms"],
            "rng_state": snap_frame.header["rng_state"],
            "replay_log": snap_frame.header["replay_log"],
            "work_overlay": manifest,
        }),
        snap_frame.payload.clone(),
    ));
    assert_eq!(missing_res[0].op(), Some("error"));
    assert_eq!(missing_res[0].header["kind"], "overlay_blob_missing");

    // Case 2: Mutate `repo_dir` while paused -> base drift rejected!
    fs::write(repo_dir.join("a.txt"), "v1-changed-externally").unwrap();
    let mut srv_drift = HostServer::new(make_server_cfg(Some(store_dir.clone())));
    let drift_res = srv_drift.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "drift-2",
            "source": source,
            "grant": {
                "repo_dir": repo_dir,
                "work_overlay": { "verify_base_hash": true }
            },
            "limits": {},
            "clock_ms": snap_frame.header["clock_ms"],
            "rng_state": snap_frame.header["rng_state"],
            "replay_log": snap_frame.header["replay_log"],
            "work_overlay": snap_frame.header["work_overlay"],
        }),
        snap_frame.payload.clone(),
    ));
    assert_eq!(drift_res[0].op(), Some("error"));
    assert_eq!(drift_res[0].header["kind"], "overlay_base_drift");

    // Case 3: Opt-out `verify_base_hash: false` restores cleanly even after base drift!
    let ok_res = srv_drift.handle_frame(&RawFrame::new(
        json!({
            "op": "restore",
            "session_id": "drift-3",
            "source": source,
            "grant": {
                "repo_dir": repo_dir,
                "work_overlay": { "verify_base_hash": false }
            },
            "limits": {},
            "clock_ms": snap_frame.header["clock_ms"],
            "rng_state": snap_frame.header["rng_state"],
            "replay_log": snap_frame.header["replay_log"],
            "work_overlay": snap_frame.header["work_overlay"],
        }),
        snap_frame.payload.clone(),
    ));
    assert_eq!(ok_res[0].op(), Some("host_call"));

    // Verify normal (non-overlay) snapshot & done omit overlay headers completely
    let mut no_ov_map = BTreeMap::new();
    no_ov_map.insert("x", 1);
    let _ = no_ov_map;
}

#[test]
fn host_server_without_overlay_omits_overlay_headers() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let mut srv = HostServer::new(make_server_cfg(None));

    let source = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let _c = cx.agents.spawn(Task::new("pause")).await?;
    Ok(())
}
"#;
    let hc = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "no-ov",
        "source": source,
        "grant": { "repo_dir": repo_dir },
        "limits": {}
    })));
    assert_eq!(hc[0].op(), Some("host_call"));

    let snap = srv.handle_frame(&RawFrame::json(json!({
        "op": "snapshot",
        "session_id": "no-ov"
    })));
    assert!(snap[0].header.get("work_overlay").is_none());

    let done = srv.handle_frame(&RawFrame::json(json!({
        "op": "resume",
        "session_id": "no-ov",
        "reply": { "ok": true, "value": { "id": "c1" } }
    })));
    assert_eq!(done[0].op(), Some("done"));
    assert!(done[0].header.get("work_overlay").is_none());
    assert!(done[0].header.get("work_overlay_diff").is_none());
}

#[cfg(unix)]
#[test]
fn work_overlay_enforces_fs_grant_ro_rw_deny_and_symlinks() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    fs::create_dir_all(base_dir.join("docs/secret")).unwrap();
    fs::create_dir_all(base_dir.join("out/locked")).unwrap();
    fs::create_dir_all(base_dir.join("other")).unwrap();

    fs::write(base_dir.join("docs/guide.md"), "base-guide").unwrap();
    fs::write(base_dir.join("docs/secret/key.txt"), "DENY_BASE_KEY").unwrap();
    fs::write(base_dir.join("out/base.txt"), "base-out").unwrap();
    fs::write(base_dir.join("out/locked/a.txt"), "DENY_LOCKED").unwrap();
    fs::write(base_dir.join("other/hidden.txt"), "OUTSIDE_SCOPE").unwrap();
    fs::write(base_dir.join("bad.secret"), "DENY_GLOB_SECRET").unwrap();
    symlink(base_dir.join("docs/guide.md"), base_dir.join("out/link_to_ro")).unwrap();
    symlink(base_dir.join("docs/secret/key.txt"), base_dir.join("out/link_to_secret")).unwrap();

    // 1. Direct LocalCaps + OverlayFs + FsGrantConfig checks
    let store = Arc::new(MemoryBlobStore::new());
    let overlay = OverlayFs::new(&base_dir, store, 1024 * 1024, 128, true).unwrap();
    let fs_grant = FsGrantConfig {
        ro: vec!["docs".into()],
        rw: vec!["out".into()],
        deny: vec!["docs/secret".into(), "out/locked".into(), "*.secret".into()],
    };
    let mut caps = LocalCaps::new(LocalCapsConfig {
        repo_root: Some(base_dir.clone()),
        ..LocalCapsConfig::default()
    })
    .unwrap()
    .with_work_overlay(overlay)
    .with_fs_grant(Some(fs_grant))
    .unwrap();

    // Allowed read in `ro` and read/write in `rw`
    assert_eq!(
        caps.dispatch(&req("work", "read_to_string", json!({"path": "docs/guide.md"})))
            .unwrap()
            .as_str(),
        Some("base-guide")
    );
    caps.dispatch(&req(
        "work",
        "write",
        json!({"path": "out/new.txt", "contents": "overlay-written"}),
    ))
    .unwrap();
    assert_eq!(
        caps.dispatch(&req("work", "read_to_string", json!({"path": "out/new.txt"})))
            .unwrap()
            .as_str(),
        Some("overlay-written")
    );

    // `ro`-only paths forbid writes in overlay
    assert!(matches!(
        caps.dispatch(&req(
            "work",
            "write",
            json!({"path": "docs/guide.md", "contents": "pwn"})
        )),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        caps.dispatch(&req("work", "create_dir_all", json!({"path": "docs/newdir"}))),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        caps.dispatch(&req("work", "remove_file", json!({"path": "docs/guide.md"}))),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        caps.dispatch(&req(
            "work",
            "rename",
            json!({"from": "docs/guide.md", "to": "out/stolen.md"})
        )),
        Err(TineError::PermissionDenied(_))
    ));

    // `deny` paths forbid reads & writes in overlay (and symlink targets!)
    for p in ["docs/secret/key.txt", "out/locked/a.txt", "bad.secret", "out/link_to_secret", "other/hidden.txt"] {
        assert!(
            matches!(
                caps.dispatch(&req("work", "read_to_string", json!({"path": p}))),
                Err(TineError::PermissionDenied(_))
            ),
            "expected PermissionDenied reading `{p}`"
        );
        assert!(
            matches!(
                caps.dispatch(&req("work", "write", json!({"path": p, "contents": "x"}))),
                Err(TineError::PermissionDenied(_))
            ),
            "expected PermissionDenied writing `{p}`"
        );
    }
    assert!(matches!(
        caps.dispatch(&req(
            "work",
            "write",
            json!({"path": "out/link_to_ro", "contents": "symlink-bypass"})
        )),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        caps.dispatch(&req("work", "rename", json!({"from": "out", "to": "out_moved"}))),
        Err(TineError::PermissionDenied(_))
    ));

    // `subdir` / `file` narrow writability accurately and reject denied paths
    let sub_docs = caps.dispatch(&req("work", "subdir", json!({"path": "docs"}))).unwrap();
    assert_eq!(sub_docs["writable"].as_bool(), Some(false));
    let f_docs = caps
        .dispatch(&req("work", "file", json!({"path": "docs/guide.md"})))
        .unwrap();
    assert_eq!(f_docs["writable"].as_bool(), Some(false));
    assert!(matches!(
        caps.dispatch(&req("work", "subdir", json!({"path": "docs/secret"}))),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        caps.dispatch(&req("work", "read_dir", json!({"path": "other"}))),
        Err(TineError::PermissionDenied(_))
    ));

    // `read_dir` and `glob` filter out denied and out-of-scope entries
    let root_items = caps.dispatch(&req("work", "read_dir", json!({"path": "."}))).unwrap();
    let root_names: Vec<String> = root_items
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(root_names, vec!["docs", "out"]);

    let docs_items = caps.dispatch(&req("work", "read_dir", json!({"path": "docs"}))).unwrap();
    let docs_names: Vec<String> = docs_items
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(docs_names, vec!["guide.md"]);

    let globbed = caps.dispatch(&req("work", "glob", json!({"pattern": "**/*"}))).unwrap();
    let glob_paths: Vec<String> = globbed
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        glob_paths,
        vec![
            "docs/guide.md",
            "out/base.txt",
            "out/link_to_ro",
            "out/new.txt",
        ]
    );

    // 2. End-to-end via HostServer with work_overlay + grant.fs
    let mut srv = HostServer::new(make_server_cfg(None));
    let src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    assert_eq!(cx.work.read_to_string("docs/guide.md").await?, "base-guide");
    assert!(matches!(cx.work.write("docs/guide.md", "no").await, Err(TineError::PermissionDenied(_))));
    assert!(matches!(cx.work.read_to_string("docs/secret/key.txt").await, Err(TineError::PermissionDenied(_))));
    cx.work.write("out/guest.txt", "guest-overlay-ok").await?;
    let all = cx.work.glob("out/**/*").await?;
    assert!(all.contains(&"out/guest.txt".to_string()));
    assert!(!all.iter().any(|p| p.contains("locked")));
    println!("ov_fs_ok={}", cx.work.read_to_string("out/guest.txt").await?);
    Ok(())
}
"#;
    let resp = srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "ov-fs-grant",
        "source": src,
        "grant": {
            "profile": "local",
            "repo_dir": base_dir,
            "work_overlay": { "base_dir": base_dir },
            "fs": {
                "ro": ["docs"],
                "rw": ["out"],
                "deny": ["docs/secret", "out/locked", "*.secret"]
            }
        },
        "limits": {}
    })));
    assert_eq!(resp[0].op(), Some("done"), "unexpected resp: {resp:?}");
    assert_eq!(resp[0].header["stdout"], "ov_fs_ok=guest-overlay-ok\n");
    // Base directory untouched
    assert!(!base_dir.join("out/guest.txt").exists());
    assert_eq!(fs::read_to_string(base_dir.join("docs/guide.md")).unwrap(), "base-guide");
}

#[test]
fn overlay_dir_rename_tombstones_base_preserves_empty_dirs_and_blocks_resurrection() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    fs::create_dir_all(base_dir.join("dir_a/sub")).unwrap();
    fs::create_dir_all(base_dir.join("dir_a/empty_sub")).unwrap();
    fs::create_dir_all(base_dir.join("dir_a/file_to_dir_parent")).unwrap();
    fs::write(base_dir.join("dir_a/sub/keep.txt"), "keep").unwrap();
    fs::write(base_dir.join("dir_a/sub/deleted.txt"), "secret-deleted").unwrap();
    fs::write(base_dir.join("dir_a/file_to_dir_parent/was_file"), "old").unwrap();

    let store = Arc::new(MemoryBlobStore::new());
    let mut ov = OverlayFs::new(&base_dir, store, 1024 * 1024, 256, true).unwrap();

    // Delete base file inside `dir_a/sub`, and replace base file `was_file` with an overlay dir.
    ov.handle_fs(
        "remove_file",
        &TineJsonValue::from_serde_json(json!({"path": "dir_a/sub/deleted.txt"})),
    )
    .unwrap();
    ov.handle_fs(
        "remove_file",
        &TineJsonValue::from_serde_json(json!({"path": "dir_a/file_to_dir_parent/was_file"})),
    )
    .unwrap();
    ov.handle_fs(
        "create_dir_all",
        &TineJsonValue::from_serde_json(json!({"path": "dir_a/file_to_dir_parent/was_file"})),
    )
    .unwrap();
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(
            json!({"path": "dir_a/file_to_dir_parent/was_file/child.txt", "contents": "new"}),
        ),
    )
    .unwrap();

    // Reject `.` and cycle renames.
    assert!(matches!(
        ov.handle_fs("rename", &TineJsonValue::from_serde_json(json!({"from": ".", "to": "x"}))),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        ov.handle_fs(
            "rename",
            &TineJsonValue::from_serde_json(json!({"from": "dir_a", "to": "dir_a/into_self"}))
        ),
        Err(TineError::InvalidInput(_))
    ));

    // Rename `dir_a` -> `dir_b`.
    ov.handle_fs(
        "rename",
        &TineJsonValue::from_serde_json(json!({"from": "dir_a", "to": "dir_b"})),
    )
    .unwrap();

    // `dir_a` and all base entries under it must be gone.
    assert_eq!(
        ov.handle_fs("exists", &TineJsonValue::from_serde_json(json!({"path": "dir_a"})))
            .unwrap()
            .as_bool(),
        Some(false)
    );
    assert_eq!(
        ov.handle_fs(
            "exists",
            &TineJsonValue::from_serde_json(json!({"path": "dir_a/empty_sub"}))
        )
        .unwrap()
        .as_bool(),
        Some(false)
    );

    // `dir_b` preserves live files + empty base subdirs, and NEVER resurrects `deleted.txt`.
    assert_eq!(
        ov.handle_fs(
            "read_to_string",
            &TineJsonValue::from_serde_json(json!({"path": "dir_b/sub/keep.txt"}))
        )
        .unwrap()
        .as_str(),
        Some("keep")
    );
    assert_eq!(
        ov.handle_fs(
            "read_to_string",
            &TineJsonValue::from_serde_json(json!({"path": "dir_b/file_to_dir_parent/was_file/child.txt"}))
        )
        .unwrap()
        .as_str(),
        Some("new")
    );
    assert_eq!(
        ov.handle_fs(
            "metadata",
            &TineJsonValue::from_serde_json(json!({"path": "dir_b/empty_sub"}))
        )
        .unwrap()["is_dir"]
            .as_bool(),
        Some(true)
    );
    assert_eq!(
        ov.handle_fs(
            "exists",
            &TineJsonValue::from_serde_json(json!({"path": "dir_b/sub/deleted.txt"}))
        )
        .unwrap()
        .as_bool(),
        Some(false)
    );

    // Re-creating `dir_a/sub` later must NOT resurrect base files or empty subdirs under `dir_a`.
    ov.handle_fs(
        "create_dir_all",
        &TineJsonValue::from_serde_json(json!({"path": "dir_a/sub"})),
    )
    .unwrap();
    assert_eq!(
        ov.handle_fs(
            "exists",
            &TineJsonValue::from_serde_json(json!({"path": "dir_a/sub/keep.txt"}))
        )
        .unwrap()
        .as_bool(),
        Some(false)
    );
    assert_eq!(
        ov.handle_fs(
            "exists",
            &TineJsonValue::from_serde_json(json!({"path": "dir_a/sub/deleted.txt"}))
        )
        .unwrap()
        .as_bool(),
        Some(false)
    );
    assert_eq!(
        ov.handle_fs(
            "exists",
            &TineJsonValue::from_serde_json(json!({"path": "dir_a/empty_sub"}))
        )
        .unwrap()
        .as_bool(),
        Some(false)
    );
    let dir_a_items = ov
        .handle_fs("read_dir", &TineJsonValue::from_serde_json(json!({"path": "dir_a"})))
        .unwrap();
    assert_eq!(dir_a_items.as_array().unwrap().len(), 1);
    assert_eq!(dir_a_items.as_array().unwrap()[0]["name"].as_str(), Some("sub"));
}

#[test]
fn overlay_from_manifest_rejects_inconsistent_and_non_normalized() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    fs::create_dir_all(&base_dir).unwrap();
    let base_hash = compute_tree_hash(&base_dir).unwrap();
    let store = Arc::new(MemoryBlobStore::new());
    let h = store.put(b"abc").unwrap();

    // 1. Non-normalized path (`a//b` or `./a`)
    let mut bad_norm = BTreeMap::new();
    bad_norm.insert("a//b".to_string(), OverlayEntry::Dir);
    let m_norm = OverlayManifest {
        version: OVERLAY_MANIFEST_VERSION,
        base_tree_hash: base_hash.clone(),
        total_bytes: 0,
        entries: bad_norm,
    };
    assert!(matches!(
        OverlayFs::from_manifest(&base_dir, store.clone(), m_norm, 1024, 64, true),
        Err(OverlayRestoreError::InvalidManifest(_))
    ));

    // 2. Live `File` beneath `Tombstone`
    let mut tomb_parent = BTreeMap::new();
    tomb_parent.insert("a".to_string(), OverlayEntry::Tombstone);
    tomb_parent.insert("a/b.txt".to_string(), OverlayEntry::File { hash: h.clone(), len: 3 });
    let m_tomb = OverlayManifest {
        version: OVERLAY_MANIFEST_VERSION,
        base_tree_hash: base_hash.clone(),
        total_bytes: 3,
        entries: tomb_parent,
    };
    assert!(matches!(
        OverlayFs::from_manifest(&base_dir, store.clone(), m_tomb, 1024, 64, true),
        Err(OverlayRestoreError::InvalidManifest(_))
    ));

    // 3. Live `Dir` beneath `File`
    let mut file_parent = BTreeMap::new();
    file_parent.insert("a".to_string(), OverlayEntry::File { hash: h, len: 3 });
    file_parent.insert("a/sub".to_string(), OverlayEntry::Dir);
    let m_file = OverlayManifest {
        version: OVERLAY_MANIFEST_VERSION,
        base_tree_hash: base_hash,
        total_bytes: 3,
        entries: file_parent,
    };
    assert!(matches!(
        OverlayFs::from_manifest(&base_dir, store, m_file, 1024, 64, true),
        Err(OverlayRestoreError::InvalidManifest(_))
    ));
}

#[test]
fn overlay_commit_manifest_three_phase_file_dir_swap_and_symlinks() {
    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(base_dir.join("dir_to_file/nested")).unwrap();
    fs::create_dir_all(base_dir.join("old_dir/inner")).unwrap();
    fs::write(base_dir.join("file_to_dir"), "was-file").unwrap();
    fs::write(base_dir.join("dir_to_file/nested/a.txt"), "in-dir").unwrap();
    fs::write(base_dir.join("old_dir/inner/b.txt"), "drop-me").unwrap();

    // Seed `target_dir` identically to `base_dir`.
    fs::create_dir_all(target_dir.join("dir_to_file/nested")).unwrap();
    fs::create_dir_all(target_dir.join("old_dir/inner")).unwrap();
    fs::write(target_dir.join("file_to_dir"), "was-file").unwrap();
    fs::write(target_dir.join("dir_to_file/nested/a.txt"), "in-dir").unwrap();
    fs::write(target_dir.join("old_dir/inner/b.txt"), "drop-me").unwrap();

    let store = Arc::new(MemoryBlobStore::new());
    let mut ov = OverlayFs::new(&base_dir, store.clone(), 1024 * 1024, 256, true).unwrap();

    // 1. file -> dir swap (`file_to_dir` -> directory with `child.txt`)
    ov.handle_fs(
        "remove_file",
        &TineJsonValue::from_serde_json(json!({"path": "file_to_dir"})),
    )
    .unwrap();
    ov.handle_fs(
        "create_dir_all",
        &TineJsonValue::from_serde_json(json!({"path": "file_to_dir"})),
    )
    .unwrap();
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "file_to_dir/child.txt", "contents": "now-dir"})),
    )
    .unwrap();

    // 2. dir -> file swap (`dir_to_file` renamed away, replaced by file `dir_to_file`)
    ov.handle_fs(
        "rename",
        &TineJsonValue::from_serde_json(json!({"from": "dir_to_file", "to": "moved_dir"})),
    )
    .unwrap();
    ov.handle_fs(
        "write",
        &TineJsonValue::from_serde_json(json!({"path": "dir_to_file", "contents": "now-file"})),
    )
    .unwrap();

    // 3. Nested dir rename leaving dir tombstones (`old_dir` -> `new_dir`), then `remove_file` on a file shadowing dir?
    ov.handle_fs(
        "rename",
        &TineJsonValue::from_serde_json(json!({"from": "old_dir", "to": "new_dir"})),
    )
    .unwrap();

    let manifest = ov.manifest();
    let stats = commit_manifest_to(store.as_ref(), &manifest, &target_dir).unwrap();
    assert!(stats.files_written >= 3);
    assert!(stats.files_removed >= 2);
    assert_eq!(
        fs::read_to_string(target_dir.join("file_to_dir/child.txt")).unwrap(),
        "now-dir"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join("dir_to_file")).unwrap(),
        "now-file"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join("moved_dir/nested/a.txt")).unwrap(),
        "in-dir"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join("new_dir/inner/b.txt")).unwrap(),
        "drop-me"
    );
    assert!(!target_dir.join("old_dir").exists());

    // Symlink in commit target must be rejected before mutating.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_target = tmp.path().join("sym_target");
        fs::create_dir_all(&sym_target).unwrap();
        fs::write(sym_target.join("real.txt"), "x").unwrap();
        symlink(sym_target.join("real.txt"), sym_target.join("link.txt")).unwrap();
        let mut sym_entries = BTreeMap::new();
        sym_entries.insert("link.txt".to_string(), OverlayEntry::Tombstone);
        let sym_manifest = OverlayManifest {
            version: OVERLAY_MANIFEST_VERSION,
            base_tree_hash: compute_tree_hash(&sym_target).unwrap(),
            total_bytes: 0,
            entries: sym_entries,
        };
        assert!(matches!(
            commit_manifest_to(store.as_ref(), &sym_manifest, &sym_target),
            Err(TineError::PermissionDenied(_))
        ));
        assert!(fs::symlink_metadata(sym_target.join("link.txt")).is_ok());
    }
}

#[cfg(unix)]
#[test]
fn local_caps_and_overlay_read_dir_symlinks_tree_hash_determinism_and_dot_rename() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("root");
    fs::create_dir_all(root.join("real_dir")).unwrap();
    fs::write(root.join("real_dir/file.txt"), "hello").unwrap();
    fs::write(root.join("plain.txt"), "plain").unwrap();
    // Internal symlink sorting BEFORE `real_dir` (`a_link -> real_dir`) + file symlink + cycle!
    symlink(root.join("real_dir"), root.join("a_link")).unwrap();
    symlink(root.join("plain.txt"), root.join("b_file_link")).unwrap();
    symlink(root.join("real_dir"), root.join("real_dir/cycle")).unwrap();

    // `compute_tree_hash` is deterministic and doesn't let `a_link` hide `real_dir` or spin on cycle.
    let h1 = compute_tree_hash(&root).unwrap();
    let h2 = compute_tree_hash(&root).unwrap();
    assert_eq!(h1, h2);

    let store = Arc::new(MemoryBlobStore::new());
    let mut ov = OverlayFs::new(&root, store, 1024 * 1024, 128, true).unwrap();
    let mut caps = LocalCaps::new(LocalCapsConfig {
        repo_root: Some(root.clone()),
        work_root: Some(root.clone()),
        ..LocalCapsConfig::default()
    })
    .unwrap();

    // `glob("**/*")` includes both `a_link/file.txt` and `real_dir/file.txt`.
    let disk_glob = caps
        .dispatch(&req("work", "glob", json!({"pattern": "**/*"})))
        .unwrap();
    let disk_paths: Vec<&str> = disk_glob
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(disk_paths.contains(&"a_link/file.txt"));
    assert!(disk_paths.contains(&"real_dir/file.txt"));

    // `read_dir` symlink `is_file`/`is_dir` matches between LocalCaps (disk) and OverlayFs.
    let disk_rd = caps
        .dispatch(&req("work", "read_dir", json!({"path": "."})))
        .unwrap();
    let ov_rd = ov
        .handle_fs("read_dir", &TineJsonValue::from_serde_json(json!({"path": "."})))
        .unwrap();
    assert_eq!(disk_rd, ov_rd);

    let find_entry = |arr: &TineJsonValue, name: &str| {
        arr.as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"].as_str() == Some(name))
            .unwrap()
            .clone()
    };
    let link_dir = find_entry(&disk_rd, "a_link");
    assert_eq!(link_dir["is_dir"].as_bool(), Some(true));
    assert_eq!(link_dir["is_file"].as_bool(), Some(false));
    let link_file = find_entry(&disk_rd, "b_file_link");
    assert_eq!(link_file["is_file"].as_bool(), Some(true));
    assert_eq!(link_file["is_dir"].as_bool(), Some(false));

    // `LocalCaps` disk rename rejects `.` or `""`.
    for dot in [".", ""] {
        assert!(matches!(
            caps.dispatch(&req("work", "rename", json!({"from": dot, "to": "moved"}))),
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            caps.dispatch(&req("work", "rename", json!({"from": "plain.txt", "to": dot}))),
            Err(TineError::PermissionDenied(_))
        ));
    }
}

#[test]
fn overlay_blocks_vcs_metadata_by_default_and_allows_opt_in() {
    assert!(path_touches_vcs_metadata(".git"));
    assert!(path_touches_vcs_metadata(".git/hooks/pre-commit"));
    assert!(path_touches_vcs_metadata("sub/.GIT/config"));
    assert!(path_touches_vcs_metadata(".wot-ws/workspace.toml"));
    assert!(path_touches_vcs_metadata("nested/.Wot-Ws/local_store/db"));
    assert!(!path_touches_vcs_metadata(".gitignore"));
    assert!(!path_touches_vcs_metadata(".gitattributes"));
    assert!(!path_touches_vcs_metadata("src/git.rs"));
    assert!(!path_touches_vcs_metadata(".wot-ws-notes.txt"));

    let tmp = TempDir::new().unwrap();
    let base_dir = tmp.path().join("base");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(base_dir.join(".git/hooks")).unwrap();
    fs::create_dir_all(base_dir.join("sub/.wot-ws")).unwrap();
    fs::write(base_dir.join(".git/config"), "orig-git").unwrap();
    fs::write(base_dir.join("sub/.wot-ws/workspace.toml"), "orig-wot").unwrap();
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("safe.txt"), "keep").unwrap();

    let store = Arc::new(MemoryBlobStore::new());
    let mut ov = OverlayFs::new(&base_dir, store.clone(), 1024 * 1024, 128, true).unwrap();
    assert!(!ov.allow_vcs_metadata());

    // Default policy blocks all direct mutations to `.git` and `.wot-ws` components (including case variants).
    for blocked in [
        ".git/hooks/pre-commit",
        "sub/.git/config",
        ".GIT/config",
        ".wot-ws/workspace.toml",
        "nested/.WOT-WS/local_store/state",
    ] {
        assert!(
            matches!(
                ov.handle_fs(
                    "write",
                    &TineJsonValue::from_serde_json(json!({"path": blocked, "contents": "pwn"})),
                ),
                Err(TineError::PermissionDenied(_))
            ),
            "write must reject `{blocked}`"
        );
        assert!(
            matches!(
                ov.handle_fs(
                    "write_bytes",
                    &TineJsonValue::from_serde_json(json!({"path": blocked, "bytes": [1, 2, 3]})),
                ),
                Err(TineError::PermissionDenied(_))
            ),
            "write_bytes must reject `{blocked}`"
        );
        assert!(
            matches!(
                ov.handle_fs(
                    "create_dir_all",
                    &TineJsonValue::from_serde_json(json!({"path": blocked})),
                ),
                Err(TineError::PermissionDenied(_))
            ),
            "create_dir_all must reject `{blocked}`"
        );
    }

    assert!(matches!(
        ov.handle_fs(
            "remove_file",
            &TineJsonValue::from_serde_json(json!({"path": ".git/config"})),
        ),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        ov.handle_fs(
            "remove_file",
            &TineJsonValue::from_serde_json(json!({"path": "sub/.wot-ws/workspace.toml"})),
        ),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(matches!(
        ov.handle_fs(
            "rename",
            &TineJsonValue::from_serde_json(json!({"from": ".git/config", "to": "safe.txt"})),
        ),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(
        ov.handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": "safe.txt", "contents": "ok"})),
        )
        .is_ok()
    );
    assert!(matches!(
        ov.handle_fs(
            "rename",
            &TineJsonValue::from_serde_json(json!({"from": "safe.txt", "to": ".git/pwn"})),
        ),
        Err(TineError::PermissionDenied(_))
    ));
    // Directory rename containing VCS metadata in base_root must also be blocked!
    assert!(matches!(
        ov.handle_fs(
            "rename",
            &TineJsonValue::from_serde_json(json!({"from": "sub", "to": "moved_sub"})),
        ),
        Err(TineError::PermissionDenied(_))
    ));

    // `file` / `subdir` handles on `.git` / `.wot-ws` downgrade `writable` to `false`.
    let git_file = ov
        .handle_fs(
            "file",
            &TineJsonValue::from_serde_json(json!({"path": ".git/config", "writable": true})),
        )
        .unwrap();
    assert_eq!(git_file["writable"].as_bool(), Some(false));
    let wot_dir = ov
        .handle_fs(
            "subdir",
            &TineJsonValue::from_serde_json(json!({"path": "sub/.wot-ws", "writable": true})),
        )
        .unwrap();
    assert_eq!(wot_dir["writable"].as_bool(), Some(false));

    // Similar non-metadata filenames remain writable!
    for allowed in [".gitignore", ".gitattributes", "src/git.rs", ".wot-ws-notes.txt"] {
        ov.handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": allowed, "contents": "allowed"})),
        )
        .unwrap();
    }

    // Crafted OverlayManifest targeting `.git` or `.wot-ws` is rejected by both `from_manifest` and `commit_manifest_to`.
    let evil_bytes = b"evil-hook".to_vec();
    let evil_hash = store.put(&evil_bytes).unwrap();
    let base_hash = compute_tree_hash(&target_dir).unwrap();
    for bad_path in [
        ".git/hooks/pre-commit",
        "nested/.GIT/config",
        ".wot-ws/workspace.toml",
        "pkg/.wot-ws/local_store/idx",
    ] {
        let mut bad_entries = BTreeMap::new();
        bad_entries.insert(
            bad_path.to_string(),
            OverlayEntry::File {
                hash: evil_hash.clone(),
                len: evil_bytes.len() as u64,
            },
        );
        let bad_manifest = OverlayManifest {
            version: OVERLAY_MANIFEST_VERSION,
            base_tree_hash: base_hash.clone(),
            total_bytes: evil_bytes.len() as u64,
            entries: bad_entries,
        };
        assert!(matches!(
            OverlayFs::from_manifest(
                &target_dir,
                store.clone(),
                bad_manifest.clone(),
                1024 * 1024,
                128,
                true,
            ),
            Err(OverlayRestoreError::InvalidManifest(_))
        ));
        assert!(matches!(
            commit_manifest_to(store.as_ref(), &bad_manifest, &target_dir),
            Err(TineError::PermissionDenied(_))
        ));
    }
    // Even directory or tombstone entries in `.git`/`.wot-ws` are rejected on commit.
    let mut bad_dir_entries = BTreeMap::new();
    bad_dir_entries.insert(".git/hooks".to_string(), OverlayEntry::Dir);
    bad_dir_entries.insert(".wot-ws/old".to_string(), OverlayEntry::Tombstone);
    let bad_dir_manifest = OverlayManifest {
        version: OVERLAY_MANIFEST_VERSION,
        base_tree_hash: base_hash.clone(),
        total_bytes: 0,
        entries: bad_dir_entries,
    };
    assert!(matches!(
        commit_manifest_to(store.as_ref(), &bad_dir_manifest, &target_dir),
        Err(TineError::PermissionDenied(_))
    ));
    assert!(!target_dir.join(".git").exists());
    assert!(!target_dir.join(".wot-ws").exists());
    assert_eq!(fs::read_to_string(target_dir.join("safe.txt")).unwrap(), "keep");

    // Opt-in override (`with_allow_vcs_metadata(true)`, `CommitOptions { allow_vcs_metadata: true }`) succeeds.
    let mut ov_opt_in = ov.clone().with_allow_vcs_metadata(true);
    assert!(ov_opt_in.allow_vcs_metadata());
    ov_opt_in
        .handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": ".git/hooks/pre-commit", "contents": "hook"})),
        )
        .unwrap();
    ov_opt_in
        .handle_fs(
            "write",
            &TineJsonValue::from_serde_json(json!({"path": ".wot-ws/workspace.toml", "contents": "cfg"})),
        )
        .unwrap();
    let opt_in_manifest = ov_opt_in.manifest();
    assert!(matches!(
        commit_manifest_to(store.as_ref(), &opt_in_manifest, &target_dir),
        Err(TineError::PermissionDenied(_))
    ));
    let stats = commit_manifest_to_with_options(
        store.as_ref(),
        &opt_in_manifest,
        &target_dir,
        CommitOptions {
            allow_vcs_metadata: true,
        },
    )
    .unwrap();
    assert!(stats.files_written >= 6);
    assert_eq!(
        fs::read_to_string(target_dir.join(".git/hooks/pre-commit")).unwrap(),
        "hook"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join(".wot-ws/workspace.toml")).unwrap(),
        "cfg"
    );
    assert_eq!(
        fs::read_to_string(target_dir.join(".gitignore")).unwrap(),
        "allowed"
    );

    // HostServer end-to-end check: `work_overlay` blocks `.git`/`.wot-ws` by default, allows when
    // `allow_vcs_metadata: true` is granted, and `op: "overlay_commit"` requires `allow_vcs_metadata: true`.
    let srv_src = r#"
use tine_std::prelude::*;
pub async fn run(cx: Cx) -> Result<()> {
    let r1 = cx.work.write(".git/config", "evil").await;
    let r2 = cx.work.write(".wot-ws/workspace.toml", "evil").await;
    println!("git_ok={} wot_ok={}", r1.is_ok(), r2.is_ok());
    Ok(())
}
"#;
    let mut srv = HostServer::new(make_server_cfg(None));
    let denied_done = &srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vcs-deny",
        "source": srv_src,
        "grant": {
            "work_dir": base_dir,
            "work_overlay": {}
        }
    })))[0];
    assert_eq!(denied_done.op(), Some("done"), "got {denied_done:?}");
    assert_eq!(denied_done.header["stdout"], "git_ok=false wot_ok=false\n");

    let allowed_done = &srv.handle_frame(&RawFrame::json(json!({
        "op": "start",
        "session_id": "vcs-allow",
        "source": srv_src,
        "grant": {
            "work_dir": base_dir,
            "work_overlay": { "allow_vcs_metadata": true }
        }
    })))[0];
    assert_eq!(allowed_done.op(), Some("done"), "got {allowed_done:?}");
    assert_eq!(allowed_done.header["stdout"], "git_ok=true wot_ok=true\n");
    let srv_manifest = allowed_done.header["work_overlay"].clone();

    let commit_target = tmp.path().join("srv_commit");
    fs::create_dir_all(&commit_target).unwrap();
    let commit_denied = &srv.handle_frame(&RawFrame::json(json!({
        "op": "overlay_commit",
        "manifest": srv_manifest,
        "target_dir": commit_target,
    })))[0];
    assert_eq!(commit_denied.op(), Some("error"));
    assert_eq!(commit_denied.header["kind"], "overlay_commit_error");

    let commit_ok = &srv.handle_frame(&RawFrame::json(json!({
        "op": "overlay_commit",
        "manifest": srv_manifest,
        "target_dir": commit_target,
        "allow_vcs_metadata": true,
    })))[0];
    assert_eq!(commit_ok.op(), Some("overlay_committed"));
    assert_eq!(
        fs::read_to_string(commit_target.join(".git/config")).unwrap(),
        "evil"
    );
    assert_eq!(
        fs::read_to_string(commit_target.join(".wot-ws/workspace.toml")).unwrap(),
        "evil"
    );
}
