use std::sync::Arc;
use tempfile::TempDir;
use tine_std::collections::{FixedHasher, HASHER_ID, HashMap, HashSet};
use tine_std::host::{
    AgentReplyRule, ExecReplyRule, JudgeReplyRule, ReplayHost, SimFixture, SimHost, block_on,
};
use tine_std::prelude::*;

#[test]
fn deterministic_hashmap_and_hashset() {
    assert_eq!(HASHER_ID, "siphash13-v1");
    let h1 = FixedHasher::hash_one("tine_key");
    let h2 = FixedHasher::hash_one("tine_key");
    assert_eq!(h1, h2);

    let mut m1 = HashMap::new();
    let mut m2 = HashMap::new();
    for i in 0..50 {
        let k = format!("k_{i}");
        m1.insert(k.clone(), i * 2);
        m2.insert(k, i * 2);
    }
    m1.remove("k_13");
    m2.remove("k_13");
    m1.insert("k_99".to_string(), 198);
    m2.insert("k_99".to_string(), 198);

    let order1: Vec<_> = m1.iter().map(|(k, v)| (k.clone(), *v)).collect();
    let order2: Vec<_> = m2.iter().map(|(k, v)| (k.clone(), *v)).collect();
    assert_eq!(order1, order2);
    assert_eq!(m1.get("k_10"), Some(&20));
    assert_eq!(m1.get("k_13"), None);

    let mut set = HashSet::new();
    assert!(set.insert("a".to_string()));
    assert!(!set.insert("a".to_string()));
    assert!(set.contains("a"));
    assert!(set.remove("a"));
    assert!(!set.contains("a"));
}

#[test]
fn stdlib_modules_work_deterministically() {
    // JSON
    let val = tine_std::json::parse(r#"{"b": 2, "a": [true, "hi"]}"#).unwrap();
    assert_eq!(tine_std::json::to_string(&val), r#"{"a":[true,"hi"],"b":2}"#);
    let vec_in = vec![1i32, 2, 3];
    let j = to_json(&vec_in);
    let round: Vec<i32> = from_json(&j).unwrap();
    assert_eq!(round, vec_in);

    // Regex
    let re = Regex::new(r"([a-z]+)=(\d+)").unwrap();
    let caps = re.captures("x=42 y=99").unwrap();
    assert_eq!(caps.as_str(1), Some("x"));
    assert_eq!(caps.as_str(2), Some("42"));
    assert_eq!(re.find_all("x=42 y=99").len(), 2);

    // Diff & patch
    let old = "line1\nline2\nline3\n";
    let new = "line1\nline2_mod\nline3\nline4\n";
    let udiff = tine_std::diff::unified_diff(old, new, "a.txt", "b.txt");
    let patched = tine_std::diff::apply_patch(old, &udiff).unwrap();
    assert_eq!(patched, new);

    // CSV
    let rows = tine_std::csv::parse_with_headers("name,score\nalice,10\nbob,20\n").unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get("name").map(String::as_str), Some("alice"));

    // Path
    assert_eq!(tine_std::path::normalize("./src//foo/../bar.rs").unwrap(), "src/bar.rs");
    assert!(tine_std::path::normalize("../secret").is_err());
    assert!(tine_std::path::normalize("/etc/passwd").is_err());

    // Hash
    assert_eq!(tine_std::hash::sha256_str("tine").len(), 64);
    assert_eq!(tine_std::hash::blake3_str("tine").len(), 64);
}

#[test]
fn section_3_1_program_runs_on_sim_and_replays() {
    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("src")).unwrap();
    std::fs::write(repo.path().join("src/a.rs"), "SELECT * FROM users;").unwrap();
    std::fs::write(repo.path().join("src/b.rs"), "fn safe() {}").unwrap();

    let fixture = SimFixture {
        id: "sql_audit_test".to_string(),
        agents: vec![
            AgentReplyRule {
                prompt_contains: "src/a.rs".to_string(),
                found: true,
                summary: "unsafe SQL".to_string(),
                text: "found raw sql".to_string(),
                status: "ok".to_string(),
                ok: true,
                data: JsonValue::Null,
            },
            AgentReplyRule {
                prompt_contains: "src/b.rs".to_string(),
                found: false,
                summary: "clean".to_string(),
                text: "clean".to_string(),
                status: "ok".to_string(),
                ok: true,
                data: JsonValue::Null,
            },
        ],
        ..Default::default()
    };

    async fn section_3_1_run(cx: Cx) -> Result<usize> {
        let modules: Vec<String> = cx.repo.glob("src/**/*.rs").await?;
        let mut handles = Vec::new();
        for m in &modules {
            let grant = cx.repo.file(m).await?.read_only();
            let task = Task::new(format!("Audit {m} for unsafe SQL"))
                .budget_microusd(500_000)
                .grant(grant);
            handles.push(cx.agents.spawn(task).await?);
        }
        let reports = join_all(handles).await;
        let flagged = reports
            .iter()
            .filter(|r| matches!(r, Ok(rep) if rep.found()))
            .count();
        Ok(flagged)
    }

    let sim = Arc::new(SimHost::new(repo.path(), fixture).unwrap());
    let cx = Cx::from_backend(sim.clone());
    let flagged_sim = block_on(section_3_1_run(cx)).unwrap();
    assert_eq!(flagged_sim, 1);

    let log = sim.take_log();
    let replay = Arc::new(ReplayHost::new(log));
    let cx2 = Cx::from_backend(replay.clone());
    let flagged_replay = block_on(section_3_1_run(cx2)).unwrap();
    assert_eq!(flagged_replay, 1);
    assert!(replay.is_exhausted());
}

#[test]
fn sim_host_covers_all_capabilities_and_confinement() {
    let repo = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("sub")).unwrap();
    std::fs::write(repo.path().join("sub/data.txt"), "hello").unwrap();

    let fixture = SimFixture {
        clock_seed: 1000,
        rand_seed: 42,
        transcript_initial: r#"[{"id":"t1","role":"user","parts":["hello"]}]"#.to_string(),
        judge: vec![
            JudgeReplyRule {
                state_contains: "ready".to_string(),
                question_contains: "pass".to_string(),
                answer: true,
                reason: "looks good".to_string(),
                ..Default::default()
            },
            JudgeReplyRule {
                question_contains: "severity".to_string(),
                kind: "choice".to_string(),
                answer: true,
                answer_value: Some(tine_std::json::Value::String("low".to_string())),
                ..Default::default()
            },
            JudgeReplyRule {
                question_contains: "quality".to_string(),
                kind: "score".to_string(),
                answer: true,
                answer_value: Some(tine_std::json::Value::Float(0.95)),
                ..Default::default()
            },
        ],
        exec: vec![ExecReplyRule {
            cmd_contains: "echo".to_string(),
            exit_code: 0,
            stdout: "ok\n".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };

    let sim = Arc::new(SimHost::new(repo.path(), fixture).unwrap());
    let cx = Cx::from_backend(sim.clone());
    block_on(async {
        assert!(cx.repo.read_to_string("../outside").await.is_err());
        let sub = cx.repo.subdir("sub").await.unwrap();
        assert_eq!(sub.read_to_string("data.txt").await.unwrap(), "hello");
        assert!(sub.write("x.txt", "nope").await.is_err());

        cx.work.create_dir_all("out").await.unwrap();
        cx.work.write("out/result.txt", "v1").await.unwrap();
        assert!(cx.work.exists("out/result.txt").await.unwrap());
        cx.work.rename("out/result.txt", "out/final.txt").await.unwrap();
        assert_eq!(cx.work.read_to_string("out/final.txt").await.unwrap(), "v1");

        let v = cx
            .judge
            .ask(
                JsonValue::String("state is ready".to_string()),
                vec![JudgeQuestion::noul("q1", "did it pass?")],
                None,
            )
            .await
            .unwrap();
        assert!(v.all_yes());
        assert_eq!(v.len(), 1);
        assert!(v.get("q1").unwrap().is_yes());

        let v_judge = cx
            .judge
            .judge(
                JsonValue::String("state is ready".to_string()),
                vec![JudgeQuestion::noul("q1", "did it pass?")],
                None,
            )
            .await
            .unwrap();
        assert!(v_judge.any_yes());

        let v_noul = cx
            .judge
            .noul(
                JsonValue::String("state is ready".to_string()),
                "did it pass?",
                None,
            )
            .await
            .unwrap();
        assert!(v_noul.all_yes());

        let v_choice = cx
            .judge
            .choice(
                JsonValue::String("diff".to_string()),
                "pick severity",
                vec!["low".to_string(), "high".to_string()],
                None,
            )
            .await
            .unwrap();
        assert_eq!(v_choice.get("q1").unwrap().as_str(), Some("low"));

        let v_score = cx
            .judge
            .score(
                JsonValue::String("diff".to_string()),
                "rate quality",
                None,
            )
            .await
            .unwrap();
        assert_eq!(v_score.get("q1").unwrap().as_f64(), Some(0.95));

        let cc_allow = cx.judge.check_command("echo hi").await.unwrap();
        assert!(cc_allow.is_allowed());
        let cc_block = cx.judge.check_command("rm -rf /tmp/x").await.unwrap();
        assert!(!cc_block.is_allowed());
        assert_eq!(cc_block.decision, "block");

        let er = cx.exec.run("echo hi", None).await.unwrap();
        assert!(er.success());
        assert_eq!(er.output, "ok\n");
        let er_bash = cx
            .exec
            .bash("echo bash", Some(ExecOpts::new().cwd(".")))
            .await
            .unwrap();
        assert!(er_bash.success());
        let er_exec = cx.exec.exec("echo exec", None).await.unwrap();
        assert!(er_exec.success());

        let turns = cx.transcript.read().await.unwrap();
        assert_eq!(turns.len(), 1);
        let new_turns = vec![
            turns[0].clone(),
            TranscriptTurn::new(
                "t2",
                "assistant",
                vec![JsonValue::String("done".to_string())],
            ),
        ];
        let prop = cx.transcript.propose_edits(new_turns).await.unwrap();
        assert!(prop.is_adopted());
        assert!(!prop.sha256.is_empty());
        assert_eq!(cx.transcript.read().await.unwrap().len(), 2);
        let st = cx.transcript.stats().await.unwrap();
        assert_eq!(st.preserved_prefix_tokens, 128);

        assert_eq!(cx.clock.now().await.unwrap(), 1000);
        assert_eq!(cx.clock.now().await.unwrap(), 1001);

        let mut items = vec![1, 2, 3, 4, 5];
        cx.rand.shuffle(&mut items).await.unwrap();
        assert_eq!(items.len(), 5);
    });
}

#[test]
fn hashset_set_algebra_deterministic_and_tie_breaking() {
    let mut a = HashSet::new();
    for x in [30i32, 10, 20, 40] {
        a.insert(x);
    }
    let mut b = HashSet::new();
    for x in [20i32, 50, 10, 60] {
        b.insert(x);
    }

    // union: items of `a` in order, then items of `b` not in `a` in order
    let u: Vec<i32> = a.union(&b).copied().collect();
    assert_eq!(u, vec![30, 10, 20, 40, 50, 60]);

    // intersection tie-break: a.len() == b.len() (4 == 4) iterates `a`
    let inter_eq: Vec<i32> = a.intersection(&b).copied().collect();
    assert_eq!(inter_eq, vec![10, 20]);

    // intersection when `a.len() > b.len()` iterates `b`
    a.insert(70);
    let inter_smaller_b: Vec<i32> = a.intersection(&b).copied().collect();
    assert_eq!(inter_smaller_b, vec![20, 10]);

    // difference: items of `a` not in `b`
    let diff_ab: Vec<i32> = a.difference(&b).copied().collect();
    assert_eq!(diff_ab, vec![30, 40, 70]);

    // symmetric_difference: `a.difference(&b)` then `b.difference(&a)`
    let sym: Vec<i32> = a.symmetric_difference(&b).copied().collect();
    assert_eq!(sym, vec![30, 40, 70, 50, 60]);

    // self-algebra & empty sets
    let self_u: Vec<i32> = b.union(&b).copied().collect();
    assert_eq!(self_u, vec![20, 50, 10, 60]);
    assert!(b.difference(&b).next().is_none());
    assert!(b.symmetric_difference(&b).next().is_none());
    let empty: HashSet<i32> = HashSet::new();
    assert_eq!(b.union(&empty).copied().collect::<Vec<_>>(), vec![20, 50, 10, 60]);
    assert!(b.intersection(&empty).next().is_none());
}

#[cfg(feature = "sim")]
#[test]
fn sim_host_snapshot_export_restore_preserves_state_and_detects_git_drift() {
    use std::process::Command;
    use tine_std::collections::BTreeMap;
    use tine_std::host::{
        AgentReplyRule, ClockMode, HostBackend, HostRequest, SimFixture, SimHost, SimHostConfig,
        SimVcFixture, SimVcRepo, VcMountConfig,
    };
    use tine_std::json::Value;

    let tmp = tempfile::TempDir::new().unwrap();
    let git_dir = tmp.path().join("git_repo");
    std::fs::create_dir_all(&git_dir).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&git_dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    };
    git(&["init", "-b", "main"]);
    std::fs::write(git_dir.join("a.txt"), "v1\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "c1"]);

    let mut fx_revs = BTreeMap::new();
    let mut tip = BTreeMap::new();
    tip.insert("README.md".to_string(), "hello".to_string());
    fx_revs.insert("main@tip".to_string(), tip);
    let mut vc_repos = BTreeMap::new();
    vc_repos.insert(
        "fx".to_string(),
        SimVcRepo {
            revisions: fx_revs,
            ..SimVcRepo::default()
        },
    );

    let fixture = SimFixture {
        agents: vec![AgentReplyRule {
            prompt_contains: "alpha".to_string(),
            found: true,
            summary: "alpha-ok".to_string(),
            text: "txt".to_string(),
            status: "ok".to_string(),
            ok: true,
            data: Value::Null,
        }],
        transcript_initial: "[{\"id\":\"t0\",\"role\":\"user\",\"parts\":[{\"text\":\"hi\"}]}]"
            .to_string(),
        vc: SimVcFixture { repos: vc_repos },
        ..SimFixture::default()
    };

    let host = SimHost::new_unmounted(
        fixture,
        SimHostConfig {
            clock_mode: ClockMode::Virtual,
            clock_seed_ms: Some(1000),
            rand_seed: Some(77),
            vc_mounts: vec![VcMountConfig::git("up", &git_dir)],
        },
    )
    .unwrap();

    // Advance clock, rand, spawn agent, send msg, propose transcript edit, commit to both fx & mounted git vc
    assert_eq!(
        host.call(HostRequest {
            capability: "clock".into(),
            method: "now".into(),
            args: Value::Object(BTreeMap::new()),
        })
        .unwrap(),
        Value::Int(1000)
    );
    let r1 = host
        .call(HostRequest {
            capability: "rand".into(),
            method: "u64".into(),
            args: Value::Object(BTreeMap::new()),
        })
        .unwrap();
    let spawn_res = host
        .call(HostRequest {
            capability: "agents".into(),
            method: "spawn".into(),
            args: {
                let mut m = BTreeMap::new();
                m.insert("prompt".into(), Value::String("check alpha".into()));
                Value::Object(m)
            },
        })
        .unwrap();
    let agent_id = spawn_res["id"].as_str().unwrap().to_string();
    assert_eq!(agent_id, "agent-1");

    host.call(HostRequest {
        capability: "transcript".into(),
        method: "propose_edits".into(),
        args: {
            let mut m = BTreeMap::new();
            m.insert(
                "arg".into(),
                tine_std::json::parse(
                    "[{\"id\":\"t1\",\"role\":\"assistant\",\"parts\":[{\"text\":\"edited\"}]}]",
                )
                    .unwrap(),
            );
            Value::Object(m)
        },
    })
    .unwrap();

    let commit_args = {
        let mut edit = BTreeMap::new();
        edit.insert("path".into(), Value::String("a.txt".into()));
        edit.insert(
            "content".into(),
            Value::Array(b"v2-overlay\n".iter().map(|b| Value::Int(*b as i64)).collect()),
        );
        let mut m = BTreeMap::new();
        m.insert("repo".into(), Value::String("up".into()));
        m.insert("root".into(), Value::String(".".into()));
        m.insert("writable".into(), Value::Bool(true));
        m.insert("base_rev".into(), Value::String("main@tip".into()));
        m.insert("change_id".into(), Value::String("chg-up".into()));
        m.insert("expected_change_rev".into(), Value::String(String::new()));
        m.insert("edits".into(), Value::Array(vec![Value::Object(edit)]));
        m.insert("description".into(), Value::String("overlay".into()));
        Value::Object(m)
    };
    let rev_res = host
        .call(HostRequest {
            capability: "vc".into(),
            method: "commit".into(),
            args: commit_args,
        })
        .unwrap();
    let rev_id = rev_res["rev_id"].as_str().unwrap().to_string();

    let snap = host.export_snapshot().unwrap();
    let snap_json = serde_json::to_string(&snap).unwrap();
    let decoded: tine_std::host::SimHostSnapshot = serde_json::from_str(&snap_json).unwrap();
    let restored = SimHost::from_snapshot(decoded.clone()).unwrap();

    // Clock, rand, spawned agents, transcript, and mounted VC overlay survive seamlessly
    assert_eq!(
        restored
            .call(HostRequest {
                capability: "clock".into(),
                method: "now".into(),
                args: Value::Object(BTreeMap::new()),
            })
            .unwrap(),
        Value::Int(1001)
    );
    let r2_restored = restored
        .call(HostRequest {
            capability: "rand".into(),
            method: "u64".into(),
            args: Value::Object(BTreeMap::new()),
        })
        .unwrap();
    let r2_orig = host
        .call(HostRequest {
            capability: "rand".into(),
            method: "u64".into(),
            args: Value::Object(BTreeMap::new()),
        })
        .unwrap();
    assert_eq!(r2_restored, r2_orig);
    assert_ne!(r2_restored, r1);

    let waited = restored
        .call(HostRequest {
            capability: "agents".into(),
            method: "wait".into(),
            args: {
                let mut m = BTreeMap::new();
                m.insert("id".into(), Value::String(agent_id));
                Value::Object(m)
            },
        })
        .unwrap();
    assert_eq!(waited["summary"].as_str(), Some("alpha-ok"));

    let tr = restored
        .call(HostRequest {
            capability: "transcript".into(),
            method: "read".into(),
            args: Value::Object(BTreeMap::new()),
        })
        .unwrap();
    assert_eq!(tr[0]["parts"][0]["text"].as_str(), Some("edited"));

    let read_overlay = restored
        .call(HostRequest {
            capability: "vc".into(),
            method: "read".into(),
            args: {
                let mut m = BTreeMap::new();
                m.insert("repo".into(), Value::String("up".into()));
                m.insert("rev".into(), Value::String(rev_id));
                m.insert("root".into(), Value::String(".".into()));
                m.insert("path".into(), Value::String("a.txt".into()));
                Value::Object(m)
            },
        })
        .unwrap();
    let bytes: Vec<u8> = read_overlay["bytes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u8)
        .collect();
    assert_eq!(bytes, b"v2-overlay\n");

    // Advance Git HEAD on disk -> SimHost::from_snapshot detects drift!
    std::fs::write(git_dir.join("a.txt"), "v2-disk\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "c2"]);
    let err = match SimHost::from_snapshot(decoded) {
        Ok(_) => panic!("expected git HEAD drift error"),
        Err(e) => e,
    };
    assert!(err.to_string().contains("HEAD drifted"), "err: {err}");
}
