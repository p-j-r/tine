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
        transcript_initial: "{\"turn\":1}".to_string(),
        judge: vec![JudgeReplyRule {
            state_contains: "ready".to_string(),
            question_contains: "pass".to_string(),
            answer: true,
            reason: "looks good".to_string(),
        }],
        exec: vec![ExecReplyRule {
            cmd_contains: "echo".to_string(),
            exit_code: 0,
            stdout: "ok\n".to_string(),
            stderr: String::new(),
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
            .ask("state is ready", vec!["did it pass?".to_string()])
            .await
            .unwrap();
        assert!(v.all_yes());

        let er = cx.exec.run("echo hi", 5).await.unwrap();
        assert!(er.success());
        assert_eq!(er.stdout, "ok\n");

        assert_eq!(cx.transcript.read().await.unwrap(), "{\"turn\":1}");
        assert!(cx.transcript.propose("{\"turn\":2}".to_string()).await.unwrap());
        assert_eq!(cx.transcript.read().await.unwrap(), "{\"turn\":2}");

        assert_eq!(cx.clock.now().await.unwrap(), 1000);
        assert_eq!(cx.clock.now().await.unwrap(), 1001);

        let mut items = vec![1, 2, 3, 4, 5];
        cx.rand.shuffle(&mut items).await.unwrap();
        assert_eq!(items.len(), 5);
    });
}
