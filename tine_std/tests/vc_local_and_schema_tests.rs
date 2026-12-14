use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};
use tine_std::diff::{apply_patch, unified_diff_bytes, unified_diff_file};
use tine_std::host::SimFixture;
use tine_std::json::Value as JsonValue;

#[cfg(feature = "sim")]
use std::collections::BTreeMap;
#[cfg(feature = "sim")]
use std::process::Command;
#[cfg(feature = "sim")]
use std::sync::Arc;
#[cfg(feature = "sim")]
use tempfile::TempDir;
#[cfg(feature = "sim")]
use tine_std::cx::{CommitReq, Cx, VcEdit};
#[cfg(feature = "sim")]
use tine_std::error::TineError;
#[cfg(feature = "sim")]
use tine_std::host::{
    ClockMode, HostBackend, HostRequest, ReplayHost, SimHost, SimHostConfig, SimVcFixture,
    SimVcRepo, VcMountConfig, block_on,
};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

#[derive(Debug, Deserialize)]
struct BenchmarkFixtureEnvelope {
    #[serde(flatten)]
    _sim: SimFixture,
    #[serde(default)]
    checker: Option<JsonValue>,
}

#[test]
fn unified_diff_dev_null_for_added_and_deleted_files() {
    let added = unified_diff_file(None, Some("line1\nline2\n"), "src/new_mod.rs");
    assert!(added.starts_with("--- /dev/null\n+++ b/src/new_mod.rs\n"), "{added}");
    assert!(added.contains("+line1\n+line2\n"), "{added}");
    assert_eq!(apply_patch("", &added).unwrap(), "line1\nline2\n");

    let added_empty = unified_diff_file(None, Some(""), "src/empty.rs");
    assert_eq!(added_empty, "--- /dev/null\n+++ b/src/empty.rs\n");

    let deleted = unified_diff_file(Some("old1\nold2\n"), None, "src/old_mod.rs");
    assert!(
        deleted.starts_with("--- a/src/old_mod.rs\n+++ /dev/null\n"),
        "{deleted}"
    );
    assert!(deleted.contains("-old1\n-old2\n"), "{deleted}");

    let deleted_empty = unified_diff_file(Some(""), None, "src/empty_old.rs");
    assert_eq!(deleted_empty, "--- a/src/empty_old.rs\n+++ /dev/null\n");

    let modified = unified_diff_file(Some("a\n"), Some("b\n"), "src/mod.rs");
    assert!(modified.starts_with("--- a/src/mod.rs\n+++ b/src/mod.rs\n"));

    let bin_added = unified_diff_bytes(None, Some(&[0x00, 0xff, 0x42]), "assets/logo.bin");
    assert!(bin_added.contains("--- /dev/null\n+++ b/assets/logo.bin\n"));
    assert!(bin_added.contains("Binary files /dev/null and b/assets/logo.bin differ"));

    let bin_deleted = unified_diff_bytes(Some(&[0xff, 0x00]), None, "assets/old.bin");
    assert!(bin_deleted.contains("--- a/assets/old.bin\n+++ /dev/null\n"));
    assert!(bin_deleted.contains("Binary files a/assets/old.bin and /dev/null differ"));
}

#[test]
fn strict_fixture_deny_unknown_fields_and_audit_all_existing_fixtures() {
    // 1. Unknown fields on SimFixture, SimVcFixture, SimVcRepo, and reply rules must fail.
    let bad_top = r#"{"id":"x","unknown_top":1}"#;
    assert!(SimFixture::from_json_str(bad_top).is_err());

    let bad_agent = r#"{"agents":[{"prompt_contains":"a","typo":true}]}"#;
    assert!(SimFixture::from_json_str(bad_agent).is_err());

    let bad_judge = r#"{"judge":[{"question_contains":"q","extra":"nope"}]}"#;
    assert!(SimFixture::from_json_str(bad_judge).is_err());

    let bad_exec = r#"{"exec":[{"cmd_contains":"ls","bogus":0}]}"#;
    assert!(SimFixture::from_json_str(bad_exec).is_err());

    let bad_vc = r#"{"vc":{"repos":{},"extra_vc":1}}"#;
    assert!(SimFixture::from_json_str(bad_vc).is_err());

    let bad_vc_repo = r#"{"vc":{"repos":{"r":{"revisions":{},"typo_field":[]}}}}"#;
    assert!(SimFixture::from_json_str(bad_vc_repo).is_err());

    // 2. Demo fixture parses strictly into SimFixture directly.
    let demo_path = workspace_root().join("fixtures/task_vc_demo/fixture.json");
    let demo_raw = fs::read_to_string(&demo_path).expect("read task_vc_demo fixture");
    let demo_fx = SimFixture::from_json_str(&demo_raw).expect("task_vc_demo strict parse");
    assert_eq!(demo_fx.id, "task_vc_demo");
    assert!(demo_fx.vc.repos.contains_key("demo-app"));

    // 3. Audit all 55 benchmark fixtures under deny_unknown_fields.
    let fixtures_dir = workspace_root().join("fixtures");
    let mut task_dirs: Vec<PathBuf> = fs::read_dir(&fixtures_dir)
        .expect("read fixtures dir")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("task_") && n != "task_vc_demo")
        })
        .collect();
    task_dirs.sort();
    assert_eq!(task_dirs.len(), 55, "expected 55 benchmark fixtures");

    for dir in &task_dirs {
        let name = dir.file_name().unwrap().to_str().unwrap();
        let raw = fs::read_to_string(dir.join("fixture.json")).unwrap();
        // Benchmark fixtures contain `"checker"` (modeled via BenchmarkFixtureEnvelope),
        // and must have zero unknown fields anywhere else.
        let env: BenchmarkFixtureEnvelope = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("{name}: unexpected field in fixture.json: {e}"));
        assert!(
            env.checker.is_some(),
            "{name}: expected benchmark checker block"
        );
        assert!(
            SimFixture::from_json_str(&raw).is_err(),
            "{name}: strict SimFixture must reject top-level `checker`"
        );
        let mut obj: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&raw).unwrap();
        obj.remove("checker");
        let stripped = serde_json::to_string(&obj).unwrap();
        SimFixture::from_json_str(&stripped)
            .unwrap_or_else(|e| panic!("{name}: strict parse failed after removing checker: {e}"));
    }
}

#[cfg(feature = "sim")]
#[test]
fn sim_vc_fixture_diff_dev_null_and_synthesized_log_filtering() {
    let mut rev1 = BTreeMap::new();
    rev1.insert("src/a.rs".to_string(), "fn a() {}\n".to_string());
    rev1.insert("src/gone.rs".to_string(), "fn gone() {}\n".to_string());

    let mut tip = BTreeMap::new();
    tip.insert("src/a.rs".to_string(), "fn a() {}\n".to_string());
    tip.insert("src/added.rs".to_string(), "fn added() {}\n".to_string());

    let mut revisions = BTreeMap::new();
    revisions.insert("main@1".to_string(), rev1);
    revisions.insert("main@tip".to_string(), tip);

    let mut vc_repos = BTreeMap::new();
    vc_repos.insert(
        "app".to_string(),
        SimVcRepo {
            revisions,
            // Omitted `log`: SimHost must synthesize reverse-chronological entries from revisions.
            ..Default::default()
        },
    );

    let fixture = SimFixture {
        vc: SimVcFixture { repos: vc_repos },
        ..Default::default()
    };
    let repo_dir = TempDir::new().unwrap();
    let sim = Arc::new(SimHost::new(repo_dir.path(), fixture).unwrap());
    let cx = Cx::from_backend(sim);

    block_on(async {
        let tree = cx.vc.repo("app").await.unwrap().at("main@tip").await.unwrap();

        // P9: /dev/null headers for added and deleted files.
        let diff_str = tree.diff("main@1", "main@tip").await.unwrap();
        assert!(diff_str.contains("--- /dev/null\n+++ b/src/added.rs\n"), "{diff_str}");
        assert!(diff_str.contains("--- a/src/gone.rs\n+++ /dev/null\n"), "{diff_str}");

        // P10: synthesized reverse-chronological log + normalized path filtering.
        let full_log = tree.log(None, 10).await.unwrap();
        assert_eq!(full_log.len(), 2);
        assert_eq!(full_log[0].seq, 2);
        assert_eq!(full_log[0].rev, "main@tip");
        assert_eq!(full_log[1].seq, 1);
        assert_eq!(full_log[1].rev, "main@1");

        let added_log = tree.log(Some("./src/../src/added.rs"), 10).await.unwrap();
        assert_eq!(added_log.len(), 1);
        assert_eq!(added_log[0].rev, "main@tip");

        let a_log = tree.log(Some("src/a.rs"), 10).await.unwrap();
        assert_eq!(a_log.len(), 1);
        assert_eq!(a_log[0].rev, "main@1");

        // Commit prepends reverse-chronologically and updates path-filtered log.
        let c_ref = tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-1".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "src/a.rs".to_string(),
                    content: Some(b"fn a() { 1 }\n".to_vec()),
                }],
                description: "update a.rs".to_string(),
            })
            .await
            .unwrap();

        let post_log = tree.log(None, 10).await.unwrap();
        assert_eq!(post_log.len(), 3);
        assert_eq!(post_log[0].rev, c_ref.rev_id);
        assert_eq!(post_log[0].seq, 3);
        assert_eq!(post_log[1].seq, 2);
        assert_eq!(post_log[2].seq, 1);

        let a_post_log = tree.log(Some("src/a.rs"), 10).await.unwrap();
        assert_eq!(a_post_log.len(), 2);
        assert_eq!(a_post_log[0].rev, c_ref.rev_id);
        assert_eq!(a_post_log[1].rev, "main@1");
    });
}

#[cfg(feature = "sim")]
#[test]
fn plain_dir_vc_mount_covers_binary_exec_symlinks_overlay_and_confinement() {
    let dir = TempDir::new().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join("src/nested")).unwrap();
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join(".wot")).unwrap();

    fs::write(root.join("src/lib.rs"), "pub fn greet() -> &'static str { \"hi\" }\n").unwrap();
    fs::write(root.join("src/nested/mod.rs"), "// TODO: inspect\npub fn x() {}\n").unwrap();
    fs::write(root.join("bin/tool.sh"), "#!/bin/sh\necho ok\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(root.join("bin/tool.sh"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(root.join("src/lib.rs"), fs::Permissions::from_mode(0o644)).unwrap();
    }
    let bin_payload = vec![0x7f, b'E', b'L', b'F', 0x00, 0xff, 0x01, 0x02];
    fs::write(root.join("src/blob.bin"), &bin_payload).unwrap();
    fs::write(root.join(".git/config"), "[core]\n").unwrap();
    fs::write(root.join(".wot/policy"), "internal\n").unwrap();
    fs::write(root.join("OWNERS"), "alice\n").unwrap();

    // Escaping symlink + dangling symlink must never escape `<dir>`.
    let outside = TempDir::new().unwrap();
    fs::write(outside.path().join("secret.txt"), "top-secret").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path().join("secret.txt"), root.join("escape_link"))
            .unwrap();
        std::os::unix::fs::symlink(outside.path().join("missing.txt"), root.join("dangling_link"))
            .unwrap();
    }

    let mount_rw = VcMountConfig::parse_cli_spec(&format!("local={}", root.display())).unwrap();
    let mount_ro = VcMountConfig::plain_dir("local_ro", root).with_read_only(true);
    let cfg = SimHostConfig {
        vc_mounts: vec![mount_rw, mount_ro],
        ..Default::default()
    };
    let sim = Arc::new(SimHost::new_unmounted(SimFixture::default(), cfg).unwrap());
    let cx = Cx::from_backend(sim.clone());

    block_on(async {
        let tree = cx.vc.repo("local").await.unwrap().at("main@tip").await.unwrap();

        // list skips .git and .wot
        let entries = tree.list(".").await.unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert!(!names.contains(&".git"));
        assert!(!names.contains(&".wot"));
        assert!(names.contains(&"src"));
        assert!(names.contains(&"bin"));

        // binary-safe read
        assert_eq!(tree.read("src/blob.bin").await.unwrap(), bin_payload);

        // stat byte size + executable bit
        let st_bin = tree.stat("bin/tool.sh").await.unwrap();
        assert_eq!(st_bin.kind, "file");
        assert_eq!(st_bin.size, 18);
        #[cfg(unix)]
        assert!(st_bin.executable);

        let st_lib = tree.stat("src/lib.rs").await.unwrap();
        assert!(!st_lib.executable);

        // search skips binary files with NUL bytes, supports glob filtering
        let hits = tree
            .search(r"TODO|ELF", Some(vec!["src/**/*.rs".to_string()]))
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "src/nested/mod.rs");

        // 1-entry synthesized log
        let log = tree.log(None, 10).await.unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].seq, 1);

        // traversal & symlink & .git confinement
        assert!(matches!(
            tree.read("../outside").await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            tree.read(".git/config").await,
            Err(TineError::PermissionDenied(_))
        ));
        #[cfg(unix)]
        {
            assert!(matches!(
                tree.read("escape_link").await,
                Err(TineError::PermissionDenied(_))
            ));
            assert!(matches!(
                tree.read("dangling_link").await,
                Err(TineError::PermissionDenied(_))
            ));
        }

        // subdir scoping
        let sub = tree.subdir("src").await.unwrap();
        assert!(matches!(
            sub.read("../bin/tool.sh").await,
            Err(TineError::PermissionDenied(_))
        ));

        // protected_paths on commit
        assert!(matches!(
            tree.commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "c-prot".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "OWNERS".to_string(),
                    content: Some(b"mallory\n".to_vec()),
                }],
                description: "modify OWNERS".to_string(),
            })
            .await,
            Err(TineError::PermissionDenied(_))
        ));

        // in-memory CoW commit, diff (/dev/null), log, status, check, submit
        let r1 = tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-local".to_string(),
                expected_change_rev: String::new(),
                edits: vec![
                    VcEdit {
                        path: "src/added.rs".to_string(),
                        content: Some(b"pub fn added() {}\n".to_vec()),
                    },
                    VcEdit {
                        path: "src/lib.rs".to_string(),
                        content: None,
                    },
                ],
                description: "add and delete in overlay".to_string(),
            })
            .await
            .unwrap();

        let d = tree.diff("main@1", &r1.rev_id).await.unwrap();
        assert!(d.contains("--- /dev/null\n+++ b/src/added.rs\n"), "{d}");
        assert!(d.contains("--- a/src/lib.rs\n+++ /dev/null\n"), "{d}");

        let st = tree.status("chg-local").await.unwrap();
        assert_eq!(st.status, "open");
        let chk = tree.check("chg-local", false).await.unwrap();
        assert!(chk.passed);
        let sub_res = tree.submit("chg-local", &r1.rev_id, false).await.unwrap();
        assert_eq!(sub_res.state, "landed");
        assert_eq!(sub_res.main_seq, Some(2));

        // Tip now reflects overlay while disk `<dir>` was NEVER modified.
        let tip2 = cx.vc.repo("local").await.unwrap().at("main@tip").await.unwrap();
        assert!(tip2.read("src/added.rs").await.is_ok());
        assert!(matches!(tip2.read("src/lib.rs").await, Err(TineError::NotFound(_))));
        assert!(!root.join("src/added.rs").exists());
        assert!(root.join("src/lib.rs").exists());

        // read_only mount rejects commit
        let ro_tree = cx
            .vc
            .repo("local_ro")
            .await
            .unwrap()
            .at("main@tip")
            .await
            .unwrap();
        assert!(!ro_tree.is_writable());
        assert!(matches!(
            ro_tree
                .commit(CommitReq {
                    base_rev: "main@tip".to_string(),
                    change_id: "c-ro".to_string(),
                    expected_change_rev: String::new(),
                    edits: vec![VcEdit {
                        path: "src/x.rs".to_string(),
                        content: Some(b"x".to_vec()),
                    }],
                    description: "ro".to_string(),
                })
                .await,
            Err(TineError::PermissionDenied(_))
        ));
    });
}

#[cfg(feature = "sim")]
fn git_cmd(repo: &Path, args: &[&str], author_name: &str, ts: &str) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .env("GIT_AUTHOR_NAME", author_name)
        .env("GIT_AUTHOR_EMAIL", "dev@example.com")
        .env("GIT_COMMITTER_NAME", author_name)
        .env("GIT_COMMITTER_EMAIL", "dev@example.com")
        .env("GIT_AUTHOR_DATE", ts)
        .env("GIT_COMMITTER_DATE", ts)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[cfg(feature = "sim")]
#[test]
fn git_vc_backend_full_history_blame_diff_binary_exec_security_and_overlay() {
    // Reject non-git directory cleanly at mount time.
    let plain_tmp = TempDir::new().unwrap();
    let bad_cfg = SimHostConfig {
        vc_mounts: vec![VcMountConfig::git("bad", plain_tmp.path())],
        ..Default::default()
    };
    assert!(SimHost::new_unmounted(SimFixture::default(), bad_cfg).is_err());

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path();
    git_cmd(repo, &["init", "-b", "main"], "alice", "2025-01-01T00:00:00Z");

    // Commit 1 (main@1, seq=1): initial files + doomed file + binary + script
    fs::create_dir_all(repo.join("src/sub")).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    fs::write(repo.join("src/app.rs"), "line1_alice\nline2_alice\n").unwrap();
    fs::write(repo.join("src/legacy.rs"), "fn legacy() {}\n").unwrap();
    fs::write(repo.join("scripts/run.sh"), "#!/bin/sh\necho hi\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(repo.join("scripts/run.sh"), fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let bin_bytes = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xfe];
    fs::write(repo.join("src/icon.png"), &bin_bytes).unwrap();
    git_cmd(repo, &["add", "."], "alice", "2025-01-01T00:00:00Z");
    git_cmd(repo, &["commit", "-m", "initial commit"], "alice", "2025-01-01T00:00:00Z");
    let sha1 = git_cmd(repo, &["rev-parse", "HEAD"], "alice", "2025-01-01T00:00:00Z")
        .trim()
        .to_string();

    // Commit 2 (main@2, seq=2): bob modifies src/app.rs and deletes src/legacy.rs and adds src/sub/new.rs
    fs::write(
        repo.join("src/app.rs"),
        "line1_alice\nline2_bob\nline3_bob\n",
    )
    .unwrap();
    fs::remove_file(repo.join("src/legacy.rs")).unwrap();
    fs::write(repo.join("src/sub/new.rs"), "pub fn query() -> &'static str { \"SELECT *\" }\n")
        .unwrap();
    fs::write(repo.join("OWNERS"), "alice\n").unwrap();
    git_cmd(repo, &["add", "-A"], "bob", "2025-01-02T00:00:00Z");
    git_cmd(
        repo,
        &["commit", "-m", "bob updates app and replaces legacy"],
        "bob",
        "2025-01-02T00:00:00Z",
    );
    let sha2 = git_cmd(repo, &["rev-parse", "HEAD"], "bob", "2025-01-02T00:00:00Z")
        .trim()
        .to_string();

    let spec = format!("upstream=git:{}", repo.display());
    let mount = VcMountConfig::parse_cli_spec(&spec).unwrap();
    let mount_ro = VcMountConfig::git("upstream_ro", repo).with_read_only(true);
    let sim = Arc::new(
        SimHost::new_unmounted(
            SimFixture::default(),
            SimHostConfig {
                vc_mounts: vec![mount, mount_ro],
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let cx = Cx::from_backend(sim.clone());

    block_on(async {
        let vc_repo = cx.vc.repo("upstream").await.unwrap();
        let tip = vc_repo.at("main@tip").await.unwrap();
        assert_eq!(tip.rev(), format!("rev:{sha2}"));

        // main@1 and rev:<short_sha> resolution
        let r1 = vc_repo.at("main@1").await.unwrap();
        assert_eq!(r1.rev(), format!("rev:{sha1}"));
        let r_short = vc_repo.at(&format!("rev:{}", &sha1[..8])).await.unwrap();
        assert_eq!(r_short.rev(), format!("rev:{sha1}"));

        // binary-safe read + verify raw HostCallRecord has blake3: object_id
        assert_eq!(tip.read("src/icon.png").await.unwrap(), bin_bytes);

        // list & stat (sizes + executable bit)
        let src_list = tip.list("src").await.unwrap();
        assert_eq!(src_list.len(), 3); // app.rs, icon.png, sub
        let sh_stat = tip.stat("scripts/run.sh").await.unwrap();
        assert_eq!(sh_stat.kind, "file");
        assert_eq!(sh_stat.size, 18);
        #[cfg(unix)]
        assert!(sh_stat.executable);
        assert!(!tip.stat("src/app.rs").await.unwrap().executable);
        assert_eq!(tip.stat("src/sub").await.unwrap().kind, "dir");

        // search (skips binary icon.png, supports glob)
        let hits = tip
            .search(r"SELECT|PNG", Some(vec!["src/**/*.rs".to_string()]))
            .await
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "src/sub/new.rs");

        // diff with /dev/null for added and deleted files
        let d = tip.diff("main@1", "main@tip").await.unwrap();
        assert!(d.contains("--- /dev/null\n+++ b/src/sub/new.rs\n"), "{d}");
        assert!(d.contains("--- a/src/legacy.rs\n+++ /dev/null\n"), "{d}");
        assert!(d.contains("--- a/src/app.rs\n+++ b/src/app.rs\n"), "{d}");

        // log: reverse-chronological with monotonic main_seq and path filter
        let all_log = tip.log(None, 10).await.unwrap();
        assert_eq!(all_log.len(), 2);
        assert_eq!(all_log[0].seq, 2);
        assert_eq!(all_log[0].rev, format!("rev:{sha2}"));
        assert_eq!(all_log[0].by, "bob");
        assert_eq!(all_log[1].seq, 1);
        assert_eq!(all_log[1].rev, format!("rev:{sha1}"));
        assert_eq!(all_log[1].by, "alice");

        let sub_log = tip.log(Some("src/sub/new.rs"), 10).await.unwrap();
        assert_eq!(sub_log.len(), 1);
        assert_eq!(sub_log[0].seq, 2);

        // blame matches main_seq and rev consistently
        let blame = tip.blame("src/app.rs").await.unwrap();
        assert_eq!(blame.len(), 3);
        assert_eq!(blame[0].line_no, 1);
        assert_eq!(blame[0].main_seq, 1);
        assert_eq!(blame[0].by, "alice");
        assert_eq!(blame[0].rev, format!("rev:{sha1}"));
        assert_eq!(blame[1].line_no, 2);
        assert_eq!(blame[1].main_seq, 2);
        assert_eq!(blame[1].by, "bob");
        assert_eq!(blame[2].main_seq, 2);

        // security: subdir, traversal, .git protection, read_only
        let sub_tree = tip.subdir("src/sub").await.unwrap();
        assert!(matches!(
            sub_tree.read("../app.rs").await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            tip.read(".git/HEAD").await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            tip.commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "c-git".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: ".git/hooks/pre-commit".to_string(),
                    content: Some(b"echo pwn".to_vec()),
                }],
                description: "blocked".to_string(),
            })
            .await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            tip.commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "c-owners".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "OWNERS".to_string(),
                    content: Some(b"mallory".to_vec()),
                }],
                description: "blocked".to_string(),
            })
            .await,
            Err(TineError::PermissionDenied(_))
        ));

        // in-memory overlay commit + blame + diff + log + submit without mutating git on disk
        let c1 = tip
            .commit(CommitReq {
                base_rev: tip.rev().to_string(),
                change_id: "chg-git-1".to_string(),
                expected_change_rev: String::new(),
                edits: vec![
                    VcEdit {
                        path: "src/app.rs".to_string(),
                        content: Some(b"line1_alice\nline2_bob\nline3_overlay\n".to_vec()),
                    },
                    VcEdit {
                        path: "src/extra.rs".to_string(),
                        content: Some(b"pub fn extra() {}\n".to_vec()),
                    },
                ],
                description: "overlay edit over git".to_string(),
            })
            .await
            .unwrap();

        let ov_tree = vc_repo.at(&c1.rev_id).await.unwrap();
        let ov_diff = ov_tree.diff("main@tip", &c1.rev_id).await.unwrap();
        assert!(ov_diff.contains("--- /dev/null\n+++ b/src/extra.rs\n"), "{ov_diff}");
        assert!(ov_diff.contains("+line3_overlay\n"), "{ov_diff}");

        let ov_blame = ov_tree.blame("src/app.rs").await.unwrap();
        assert_eq!(ov_blame.len(), 3);
        assert_eq!(ov_blame[0].by, "alice");
        assert_eq!(ov_blame[1].by, "bob");
        assert_eq!(ov_blame[2].rev, c1.rev_id);

        assert!(
            tip.log(Some("src/extra.rs"), 10)
                .await
                .unwrap()
                .is_empty(),
            "uncommitted overlay entry must not leak onto main@tip/base rev log"
        );
        let ov_log = ov_tree.log(Some("src/extra.rs"), 10).await.unwrap();
        assert_eq!(ov_log.len(), 1);
        assert_eq!(ov_log[0].rev, c1.rev_id);

        let sub_res = tip.submit("chg-git-1", &c1.rev_id, false).await.unwrap();
        assert_eq!(sub_res.state, "landed");
        assert_eq!(sub_res.main_seq, Some(3));

        let tip_after = vc_repo.at("main@tip").await.unwrap();
        let landed_log = tip_after.log(Some("src/extra.rs"), 10).await.unwrap();
        assert_eq!(landed_log.len(), 1);
        assert_eq!(landed_log[0].rev, c1.rev_id);

        let main3 = vc_repo.at("main@3").await.unwrap();
        assert_eq!(
            main3.read("src/extra.rs").await.unwrap(),
            b"pub fn extra() {}\n"
        );

        // read_only mount rejects commit
        let ro_git = cx
            .vc
            .repo("upstream_ro")
            .await
            .unwrap()
            .at("main@tip")
            .await
            .unwrap();
        assert!(!ro_git.is_writable());
        assert!(matches!(
            ro_git
                .commit(CommitReq {
                    base_rev: "main@tip".to_string(),
                    change_id: "x".to_string(),
                    expected_change_rev: String::new(),
                    edits: vec![VcEdit {
                        path: "src/app.rs".to_string(),
                        content: Some(b"no".to_vec()),
                    }],
                    description: "no".to_string(),
                })
                .await,
            Err(TineError::PermissionDenied(_))
        ));
    });

    // Verify `SimHost` recorded `object_id: "blake3:..."` on vc.read
    let call_log = sim.take_log();
    assert!(call_log.records.iter().any(|rec| {
        rec.capability == "vc"
            && rec.method == "read"
            && rec.result.as_ref().is_ok_and(|v| {
                v["object_id"]
                    .as_str()
                    .is_some_and(|oid| oid.starts_with("blake3:"))
            })
    }));

    // Verify zero git working-tree or HEAD mutations occurred on disk.
    assert_eq!(
        git_cmd(repo, &["rev-parse", "HEAD"], "alice", "2025-01-01T00:00:00Z").trim(),
        sha2
    );
    assert_eq!(
        git_cmd(repo, &["status", "--porcelain"], "alice", "2025-01-01T00:00:00Z").trim(),
        ""
    );
}

#[cfg(feature = "sim")]
#[test]
fn clock_mode_virtual_vs_real_monotonic_and_rand_seed() {
    let fx = SimFixture::default();

    // 1. Virtual clock with explicit seed & rand_seed
    let cfg_virtual = SimHostConfig {
        clock_mode: ClockMode::Virtual,
        clock_seed_ms: Some(42_000),
        rand_seed: Some(987_654_321),
        vc_mounts: Vec::new(),
    };
    let sim_v1 = SimHost::new_unmounted(fx.clone(), cfg_virtual.clone()).unwrap();
    let sim_v2 = SimHost::new_unmounted(fx.clone(), cfg_virtual).unwrap();

    let call_clock = |h: &SimHost| -> u64 {
        h.call(HostRequest {
            capability: "clock".to_string(),
            method: "now".to_string(),
            args: JsonValue::Object(BTreeMap::new()),
        })
        .unwrap()
        .as_u64()
        .unwrap()
    };
    let call_rand = |h: &SimHost| -> String {
        h.call(HostRequest {
            capability: "rand".to_string(),
            method: "u64".to_string(),
            args: JsonValue::Object(BTreeMap::new()),
        })
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
    };

    assert_eq!(call_clock(&sim_v1), 42_000);
    assert_eq!(call_clock(&sim_v1), 42_001);
    assert_eq!(call_rand(&sim_v1), call_rand(&sim_v2));

    let sim_default_rand = SimHost::new_unmounted(fx.clone(), SimHostConfig::default()).unwrap();
    assert_ne!(call_rand(&sim_v1), call_rand(&sim_default_rand));

    // 2. Real clock reads epoch ms >= 1_700_000_000_000 and is monotonic
    let sim_real = SimHost::new_unmounted(
        fx.clone(),
        SimHostConfig {
            clock_mode: ClockMode::Real,
            clock_seed_ms: None,
            rand_seed: None,
            vc_mounts: Vec::new(),
        },
    )
    .unwrap();
    let t1 = call_clock(&sim_real);
    let t2 = call_clock(&sim_real);
    assert!(t1 >= 1_700_000_000_000, "unexpected epoch ms: {t1}");
    assert!(t2 >= t1);

    // 3. Monotonic clamping when last_clock_ms exceeds system clock (simulates NTP backward jump)
    let future_floor = 9_999_999_999_999u64;
    let sim_clamped = SimHost::new_unmounted(
        fx,
        SimHostConfig {
            clock_mode: ClockMode::Real,
            clock_seed_ms: Some(future_floor),
            rand_seed: None,
            vc_mounts: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(call_clock(&sim_clamped), future_floor);
}

#[cfg(feature = "sim")]
#[test]
fn task_vc_demo_fixture_executes_and_replays_cleanly() {
    let raw = fs::read_to_string(workspace_root().join("fixtures/task_vc_demo/fixture.json"))
        .expect("read task_vc_demo fixture");
    let fixture = SimFixture::from_json_str(&raw).expect("parse task_vc_demo fixture");
    let sim = Arc::new(SimHost::new_unmounted(fixture, SimHostConfig::default()).unwrap());

    async fn run_demo_calls(cx: Cx) -> tine_std::Result<(usize, usize, bool, bool, usize, usize, String)> {
        let tree = cx.vc.repo("demo-app").await?.at("main@tip").await?;
        let entries = tree.list("src").await?;
        let bytes = tree.read("src/db.rs").await?;
        let _hits = tree
            .search(r"format!", Some(vec!["src".to_string()]))
            .await?;
        let diff_txt = tree.diff("main@1", "main@tip").await?;
        let before_log = tree.log(Some("src/db.rs"), 10).await?;
        let rev_ref = tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-demo-fix".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "src/db.rs".to_string(),
                    content: Some(b"pub fn find_user(_id: i64) -> &'static str { \"SELECT 1\" }\n".to_vec()),
                }],
                description: "Parameterize SQL lookup".to_string(),
            })
            .await?;
        let after_log = tree.log(Some("src/db.rs"), 10).await?;
        Ok((
            entries.len(),
            bytes.len(),
            diff_txt.contains("--- /dev/null"),
            diff_txt.contains("+++ /dev/null"),
            before_log.len(),
            after_log.len(),
            rev_ref.rev_id,
        ))
    }

    let res_sim = block_on(run_demo_calls(Cx::from_backend(sim.clone()))).unwrap();
    assert_eq!(res_sim.0, 3);
    assert_eq!(res_sim.1, 99);
    assert!(res_sim.2);
    assert!(res_sim.3);
    assert_eq!(res_sim.4, 2);
    assert_eq!(res_sim.5, 3);
    assert!(hits_non_empty(&sim));
    assert_eq!(res_sim.6, "rev:sim-3");

    let replay = Arc::new(ReplayHost::new(sim.take_log()));
    let res_replay = block_on(run_demo_calls(Cx::from_backend(replay.clone()))).unwrap();
    assert_eq!(res_sim, res_replay);
    assert!(replay.is_exhausted());
}

#[cfg(feature = "sim")]
fn hits_non_empty(sim: &SimHost) -> bool {
    sim.take_log().records.iter().any(|r| {
        r.capability == "vc"
            && r.method == "search"
            && r.result
                .as_ref()
                .is_ok_and(|v| v.as_array().is_some_and(|a| a.len() == 1))
    })
}

#[cfg(feature = "sim")]
#[test]
fn vc_c3_c4_security_acl_subdir_collisions_log_conflicts_and_blame() {
    // 1. GitVcBackend::open rejects subdirectory of enclosing monorepo & `.git` directly
    let git_parent = TempDir::new().unwrap();
    let repo_root = git_parent.path();
    git_cmd(repo_root, &["init", "-b", "main"], "alice", "2025-01-01T00:00:00Z");
    fs::create_dir_all(repo_root.join("pkg")).unwrap();
    fs::write(repo_root.join("pkg/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(repo_root.join("bin.dat"), [0xffu8, 0x00, 0xfe]).unwrap();
    git_cmd(repo_root, &["add", "."], "alice", "2025-01-01T00:00:00Z");
    git_cmd(repo_root, &["commit", "-m", "init"], "alice", "2025-01-01T00:00:00Z");

    let sub_mount_res = SimHost::new_unmounted(
        SimFixture::default(),
        SimHostConfig {
            vc_mounts: vec![VcMountConfig::git("sub", repo_root.join("pkg"))],
            ..Default::default()
        },
    );
    assert!(matches!(sub_mount_res, Err(TineError::InvalidInput(_))));

    let dotgit_mount_res = SimHost::new_unmounted(
        SimFixture::default(),
        SimHostConfig {
            vc_mounts: vec![VcMountConfig::git("dotgit", repo_root.join(".git"))],
            ..Default::default()
        },
    );
    assert!(matches!(dotgit_mount_res, Err(TineError::InvalidInput(_))));

    // 2. PlainDirVc: `.wot` ACL, internal symlink ACL bypasses, overlay collisions, empty dir alignment,
    //    log scoping, concurrent submit conflicts, and non-UTF-8 blame alignment.
    let plain_dir = TempDir::new().unwrap();
    let root = plain_dir.path();
    fs::create_dir_all(root.join("dir")).unwrap();
    fs::create_dir_all(root.join("empty_dir")).unwrap();
    fs::create_dir_all(root.join("parent/empty_sub")).unwrap();
    fs::create_dir_all(root.join("secret")).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join(".wot")).unwrap();

    fs::write(root.join("dir/a.txt"), "hello dir\n").unwrap();
    fs::write(root.join("dir/b.txt"), "second dir\n").unwrap();
    fs::write(root.join("blob"), "old file\n").unwrap();
    fs::write(root.join("nonutf8.bin"), [0xffu8, 0xfe, 0x00]).unwrap();
    fs::write(root.join("secret/key.txt"), "top-secret\n").unwrap();
    fs::write(root.join(".git/config"), "[core]\n").unwrap();
    fs::write(root.join(".wot/policy"), "internal\n").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join(".git/config"), root.join("link_to_git")).unwrap();
        std::os::unix::fs::symlink(root.join(".wot/policy"), root.join("link_to_wot")).unwrap();
        std::os::unix::fs::symlink(root.join("secret/key.txt"), root.join("link_to_secret"))
            .unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("link_to_secret_dir")).unwrap();
    }

    // Also include a fixture VC repo to verify fixture VC `.git`/`.wot` blocking & `subdir` confinement & `log`
    let mut fx_tip = BTreeMap::new();
    fx_tip.insert("src/a.rs".to_string(), "fn a() {}\n".to_string());
    fx_tip.insert("other/b.rs".to_string(), "fn b() {}\n".to_string());
    let mut fx_revs = BTreeMap::new();
    fx_revs.insert("main@tip".to_string(), fx_tip);
    let mut fx_repos = BTreeMap::new();
    fx_repos.insert(
        "fx".to_string(),
        SimVcRepo {
            revisions: fx_revs,
            log: vec![tine_std::cx::LogEntry {
                seq: 1,
                rev: "unmapped-rev".to_string(),
                by: "alice".to_string(),
                desc: "custom log".to_string(),
                ts: 100,
            }],
            findings: {
                let mut f = BTreeMap::new();
                f.insert(
                    "chg-f".to_string(),
                    vec![
                        tine_std::cx::Diagnostic {
                            path: ".git/hooks/x".to_string(),
                            start_line: 1,
                            end_line: 1,
                            severity: "err".to_string(),
                            rule_id: "r1".to_string(),
                            message: "hide git".to_string(),
                        },
                        tine_std::cx::Diagnostic {
                            path: ".wot/policy".to_string(),
                            start_line: 1,
                            end_line: 1,
                            severity: "err".to_string(),
                            rule_id: "r2".to_string(),
                            message: "hide wot".to_string(),
                        },
                        tine_std::cx::Diagnostic {
                            path: "src/a.rs".to_string(),
                            start_line: 1,
                            end_line: 1,
                            severity: "warn".to_string(),
                            rule_id: "r3".to_string(),
                            message: "visible".to_string(),
                        },
                    ],
                );
                f
            },
            ..Default::default()
        },
    );

    let mount_plain = VcMountConfig::plain_dir("plain", root)
        .with_deny_paths(vec!["secret".to_string()]);
    let mount_git = VcMountConfig::git("gitrepo", repo_root);
    let sim = Arc::new(
        SimHost::new_unmounted(
            SimFixture {
                vc: SimVcFixture { repos: fx_repos },
                ..Default::default()
            },
            SimHostConfig {
                vc_mounts: vec![mount_plain, mount_git],
                ..Default::default()
            },
        )
        .unwrap(),
    );
    let cx = Cx::from_backend(sim.clone());

    block_on(async {
        // .wot blocked alongside .git on MountedVcRepo
        let plain_tree = cx.vc.repo("plain").await.unwrap().at("main@tip").await.unwrap();
        assert!(matches!(
            plain_tree.read(".wot/policy").await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            plain_tree.stat(".wot").await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            plain_tree.list(".wot").await,
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            plain_tree.subdir(".wot").await,
            Err(TineError::PermissionDenied(_))
        ));

        // Internal symlink ACL bypasses blocked
        #[cfg(unix)]
        {
            for p in [
                "link_to_git",
                "link_to_wot",
                "link_to_secret",
                "link_to_secret_dir/key.txt",
            ] {
                assert!(
                    matches!(plain_tree.read(p).await, Err(TineError::PermissionDenied(_))),
                    "expected PermissionDenied for {p}"
                );
                assert!(
                    matches!(plain_tree.stat(p).await, Err(TineError::PermissionDenied(_))),
                    "expected PermissionDenied stat for {p}"
                );
            }
            let root_entries = plain_tree.list(".").await.unwrap();
            let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
            assert!(!names.contains(&"link_to_git"));
            assert!(!names.contains(&"link_to_wot"));
            assert!(!names.contains(&"link_to_secret"));
            assert!(!names.contains(&"link_to_secret_dir"));
        }

        // Non-UTF-8 blame error alignment across PlainDirVc, GitVcBackend, and overlay
        assert!(matches!(
            plain_tree.blame("nonutf8.bin").await,
            Err(TineError::InvalidInput(_))
        ));
        let git_tree = cx.vc.repo("gitrepo").await.unwrap().at("main@tip").await.unwrap();
        assert!(matches!(
            git_tree.blame("bin.dat").await,
            Err(TineError::InvalidInput(_))
        ));

        // Overlay file-over-dir (`dir` becomes file), dir-over-file (`blob` becomes dir),
        // pre-existing empty base dir add+delete alignment, and non-UTF-8 overlay blame
        let c_coll = plain_tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-coll".to_string(),
                expected_change_rev: String::new(),
                edits: vec![
                    VcEdit {
                        path: "dir".to_string(),
                        content: Some(b"now a file\n".to_vec()),
                    },
                    VcEdit {
                        path: "blob/child.txt".to_string(),
                        content: Some(b"inside new dir\n".to_vec()),
                    },
                    VcEdit {
                        path: "empty_dir/tmp.txt".to_string(),
                        content: Some(b"temp\n".to_vec()),
                    },
                    VcEdit {
                        path: "parent/empty_sub/tmp.txt".to_string(),
                        content: Some(b"temp2\n".to_vec()),
                    },
                    VcEdit {
                        path: "ov_bin.dat".to_string(),
                        content: Some(vec![0xff, 0x00, 0xfe]),
                    },
                ],
                description: "collisions".to_string(),
            })
            .await
            .unwrap();
        let c_coll2 = plain_tree
            .commit(CommitReq {
                base_rev: c_coll.rev_id.clone(),
                change_id: "chg-coll".to_string(),
                expected_change_rev: c_coll.rev_id.clone(),
                edits: vec![
                    VcEdit {
                        path: "empty_dir/tmp.txt".to_string(),
                        content: None,
                    },
                    VcEdit {
                        path: "parent/empty_sub/tmp.txt".to_string(),
                        content: None,
                    },
                ],
                description: "empty pre-existing base dir".to_string(),
            })
            .await
            .unwrap();

        let ov = cx.vc.repo("plain").await.unwrap().at(&c_coll2.rev_id).await.unwrap();
        assert!(matches!(ov.blame("ov_bin.dat").await, Err(TineError::InvalidInput(_))));

        // File-over-dir checks
        assert_eq!(ov.read("dir").await.unwrap(), b"now a file\n");
        assert!(matches!(ov.read("dir/a.txt").await, Err(TineError::NotFound(_))));
        assert_eq!(ov.stat("dir").await.unwrap().kind, "file");
        assert!(matches!(ov.stat("dir/a.txt").await, Err(TineError::NotFound(_))));
        assert!(matches!(ov.list("dir").await, Err(TineError::NotFound(_))));
        let hits = ov.search("hello dir", None).await.unwrap();
        assert!(hits.is_empty(), "shadowed dir/a.txt must not appear in search: {hits:?}");

        // Dir-over-file checks
        assert!(matches!(ov.read("blob").await, Err(TineError::NotFound(_))));
        assert_eq!(ov.read("blob/child.txt").await.unwrap(), b"inside new dir\n");
        assert_eq!(ov.stat("blob").await.unwrap().kind, "dir");
        let root_list = ov.list(".").await.unwrap();
        assert_eq!(
            root_list.iter().find(|e| e.name == "dir").unwrap().kind,
            "file"
        );
        assert_eq!(
            root_list.iter().find(|e| e.name == "blob").unwrap().kind,
            "dir"
        );
        assert_eq!(ov.list("blob").await.unwrap().len(), 1);
        assert!(matches!(ov.blame("blob").await, Err(TineError::NotFound(_))));

        // Emptied pre-existing empty base dir alignment across stat and list
        assert_eq!(ov.stat("empty_dir").await.unwrap().kind, "dir");
        assert!(ov.list("empty_dir").await.unwrap().is_empty());
        assert_eq!(ov.stat("parent/empty_sub").await.unwrap().kind, "dir");
        assert!(ov.list("parent/empty_sub").await.unwrap().is_empty());
        assert!(
            ov.list("parent")
                .await
                .unwrap()
                .iter()
                .any(|e| e.name == "empty_sub")
        );

        // Concurrent changes: log isolation & submit conflict detection
        let chg_a = plain_tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-a".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "dir/a.txt".to_string(),
                    content: Some(b"from A\n".to_vec()),
                }],
                description: "change A".to_string(),
            })
            .await
            .unwrap();
        let chg_b = plain_tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-b".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "dir/a.txt".to_string(),
                    content: Some(b"from B\n".to_vec()),
                }],
                description: "change B".to_string(),
            })
            .await
            .unwrap();
        let chg_c = plain_tree
            .commit(CommitReq {
                base_rev: "main@tip".to_string(),
                change_id: "chg-c".to_string(),
                expected_change_rev: String::new(),
                edits: vec![VcEdit {
                    path: "dir/c.txt".to_string(),
                    content: Some(b"from C\n".to_vec()),
                }],
                description: "change C".to_string(),
            })
            .await
            .unwrap();

        // main@tip log does not leak uncommitted chg-a/b/c; chg-a log does not leak chg-b
        let tip_log = plain_tree.log(None, 20).await.unwrap();
        assert_eq!(tip_log.len(), 1);
        assert_eq!(tip_log[0].rev, "main@1");
        let a_tree = cx.vc.repo("plain").await.unwrap().at(&chg_a.rev_id).await.unwrap();
        let a_log = a_tree.log(None, 20).await.unwrap();
        assert_eq!(a_log.len(), 2);
        assert_eq!(a_log[0].rev, chg_a.rev_id);

        // Land A, then B must fail with Conflict, while disjoint C rebases and lands cleanly
        plain_tree.submit("chg-a", &chg_a.rev_id, false).await.unwrap();
        assert!(matches!(
            plain_tree.submit("chg-b", &chg_b.rev_id, false).await,
            Err(TineError::Conflict(_))
        ));
        let b_status = plain_tree.status("chg-b").await.unwrap();
        assert_eq!(b_status.conflicts, vec!["dir/a.txt".to_string()]);
        plain_tree.submit("chg-c", &chg_c.rev_id, false).await.unwrap();

        let new_tip = cx.vc.repo("plain").await.unwrap().at("main@tip").await.unwrap();
        assert_eq!(new_tip.read("dir/a.txt").await.unwrap(), b"from A\n");
        assert_eq!(new_tip.read("dir/c.txt").await.unwrap(), b"from C\n");

        // Fixture VC: `.git` commit blocked, findings filters `.git`/`.wot`, unmapped log scoped to rev
        let fx_tree = cx.vc.repo("fx").await.unwrap().at("main@tip").await.unwrap();
        assert!(matches!(
            fx_tree
                .commit(CommitReq {
                    base_rev: "main@tip".to_string(),
                    change_id: "c-git".to_string(),
                    expected_change_rev: String::new(),
                    edits: vec![VcEdit {
                        path: ".git/HEAD".to_string(),
                        content: Some(b"bad".to_vec()),
                    }],
                    description: "bad".to_string(),
                })
                .await,
            Err(TineError::PermissionDenied(_))
        ));
        let diags = fx_tree.findings("chg-f").await.unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].path, "src/a.rs");
        assert!(
            fx_tree
                .log(Some("nonexistent.rs"), 10)
                .await
                .unwrap()
                .is_empty()
        );
    });

    // Direct HostBackend checks for vc.subdir `root` confinement and fail-closed `writable`
    let at_no_writable = sim
        .call(HostRequest {
            capability: "vc".into(),
            method: "at".into(),
            args: {
                let mut m = BTreeMap::new();
                m.insert("repo".into(), JsonValue::String("fx".into()));
                m.insert("rev".into(), JsonValue::String("main@tip".into()));
                JsonValue::Object(m)
            },
        })
        .unwrap();
    assert_eq!(at_no_writable["writable"].as_bool(), Some(false));

    let subdir_escape = sim.call(HostRequest {
        capability: "vc".into(),
        method: "subdir".into(),
        args: {
            let mut m = BTreeMap::new();
            m.insert("repo".into(), JsonValue::String("fx".into()));
            m.insert("rev".into(), JsonValue::String("main@tip".into()));
            m.insert("root".into(), JsonValue::String("src".into()));
            m.insert("path".into(), JsonValue::String("other".into()));
            JsonValue::Object(m)
        },
    });
    assert!(matches!(subdir_escape, Err(TineError::PermissionDenied(_))));

    let subdir_no_writable = sim
        .call(HostRequest {
            capability: "vc".into(),
            method: "subdir".into(),
            args: {
                let mut m = BTreeMap::new();
                m.insert("repo".into(), JsonValue::String("plain".into()));
                m.insert("rev".into(), JsonValue::String("main@tip".into()));
                m.insert("root".into(), JsonValue::String(".".into()));
                m.insert("path".into(), JsonValue::String("dir".into()));
                JsonValue::Object(m)
            },
        })
        .unwrap();
    assert_eq!(subdir_no_writable["writable"].as_bool(), Some(false));

    // C5: Vc::repo and VcTree::subdir honor host-returned `repo` / `root`
    struct CanonicalFieldHost;
    impl HostBackend for CanonicalFieldHost {
        fn call(&self, req: HostRequest) -> tine_std::Result<JsonValue> {
            let mut m = BTreeMap::new();
            match (req.capability.as_str(), req.method.as_str()) {
                ("vc", "repo") => {
                    m.insert("repo".into(), JsonValue::String("canon-repo".into()));
                    m.insert("writable".into(), JsonValue::Bool(true));
                }
                ("vc", "at") => {
                    m.insert("rev".into(), JsonValue::String("rev:canon".into()));
                    m.insert("writable".into(), JsonValue::Bool(true));
                }
                ("vc", "subdir") => {
                    m.insert("root".into(), JsonValue::String("canon/sub".into()));
                    m.insert("writable".into(), JsonValue::Bool(true));
                }
                _ => return Err(TineError::Host("unexpected".into())),
            }
            Ok(JsonValue::Object(m))
        }
    }
    let cx_canon = Cx::from_backend(Arc::new(CanonicalFieldHost));
    block_on(async {
        let r = cx_canon.vc.repo("alias").await.unwrap();
        assert_eq!(r.repo(), "canon-repo");
        let t = r.at("main@tip").await.unwrap();
        assert_eq!(t.repo(), "canon-repo");
        assert_eq!(t.rev(), "rev:canon");
        let s = t.subdir("sub").await.unwrap();
        assert_eq!(s.root(), "canon/sub");
    });
}
