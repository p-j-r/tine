#[cfg(feature = "sim")]
use std::sync::Arc;
#[cfg(feature = "sim")]
use tempfile::TempDir;
use tine_std::collections::{FixedHasher, HASHER_ID, HashMap, HashSet};
#[cfg(feature = "sim")]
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

#[cfg(feature = "sim")]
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

#[cfg(feature = "sim")]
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

#[test]
fn tine_json_new_scalar_types_and_bounds() {
    // B7: i8, i16, u16, isize, i128, u128, f32, char
    assert_eq!(to_json(&(-128i8)), JsonValue::Int(-128));
    assert_eq!(from_json::<i8>(&to_json(&i8::MAX)).unwrap(), i8::MAX);
    assert!(from_json::<i8>(&JsonValue::Int(128)).is_err());

    assert_eq!(to_json(&i16::MIN), JsonValue::Int(i16::MIN as i64));
    assert_eq!(from_json::<i16>(&to_json(&i16::MAX)).unwrap(), i16::MAX);
    assert!(from_json::<i16>(&JsonValue::Int(i16::MAX as i64 + 1)).is_err());

    assert_eq!(to_json(&u16::MAX), JsonValue::Int(u16::MAX as i64));
    assert_eq!(from_json::<u16>(&to_json(&u16::MAX)).unwrap(), u16::MAX);
    assert!(from_json::<u16>(&JsonValue::Int(u16::MAX as i64 + 1)).is_err());

    assert_eq!(from_json::<isize>(&to_json(&(-42isize))).unwrap(), -42);

    // i128: Int when fitting in i64, String otherwise
    assert_eq!(to_json(&123i128), JsonValue::Int(123));
    assert_eq!(to_json(&i128::MAX), JsonValue::String(i128::MAX.to_string()));
    assert_eq!(to_json(&i128::MIN), JsonValue::String(i128::MIN.to_string()));
    assert_eq!(from_json::<i128>(&to_json(&i128::MAX)).unwrap(), i128::MAX);
    assert_eq!(from_json::<i128>(&to_json(&i128::MIN)).unwrap(), i128::MIN);
    assert_eq!(from_json::<i128>(&JsonValue::Int(-99)).unwrap(), -99);

    // u128: Int when fitting in i64, String otherwise
    assert_eq!(to_json(&123u128), JsonValue::Int(123));
    assert_eq!(
        to_json(&(i64::MAX as u128 + 1)),
        JsonValue::String((i64::MAX as u128 + 1).to_string())
    );
    assert_eq!(to_json(&u128::MAX), JsonValue::String(u128::MAX.to_string()));
    assert_eq!(from_json::<u128>(&to_json(&u128::MAX)).unwrap(), u128::MAX);
    assert_eq!(from_json::<u128>(&JsonValue::Int(42)).unwrap(), 42);

    // f32
    let f = 3.25f32;
    assert_eq!(to_json(&f), JsonValue::Float(f as f64));
    assert_eq!(from_json::<f32>(&to_json(&f)).unwrap(), f);

    // char
    assert_eq!(to_json(&'λ'), JsonValue::String("λ".to_string()));
    assert_eq!(from_json::<char>(&JsonValue::String("λ".to_string())).unwrap(), 'λ');
    assert!(from_json::<char>(&JsonValue::String(String::new())).is_err());
    assert!(from_json::<char>(&JsonValue::String("ab".to_string())).is_err());

    // C1: Float bounds for as_i64 / as_u64 (no 2^63 or 2^64 saturation!)
    assert_eq!(JsonValue::Float(9_223_372_036_854_775_808.0).as_i64(), None);
    assert_eq!(
        JsonValue::Float(9_223_372_036_854_774_784.0).as_i64(),
        Some(9_223_372_036_854_774_784)
    );
    assert_eq!(
        JsonValue::Float(-9_223_372_036_854_775_808.0).as_i64(),
        Some(i64::MIN)
    );
    assert_eq!(JsonValue::Float(-9_223_372_036_854_777_856.0).as_i64(), None);
    assert_eq!(JsonValue::Float(18_446_744_073_709_551_616.0).as_u64(), None);
    assert_eq!(
        JsonValue::Float(18_446_744_073_709_549_568.0).as_u64(),
        Some(18_446_744_073_709_549_568)
    );
    assert_eq!(JsonValue::Float(f64::NAN).as_i64(), None);
    assert_eq!(JsonValue::Float(f64::INFINITY).as_u64(), None);
    assert!(from_json::<u64>(&JsonValue::Float(18_446_744_073_709_551_616.0)).is_err());
    assert!(from_json::<u64>(&to_json(&u64::MAX)).is_err());
}

#[test]
fn tine_error_from_parse_errors_and_infallible() {
    let bool_err: TineError = "not_a_bool".parse::<bool>().unwrap_err().into();
    assert!(matches!(bool_err, TineError::InvalidInput(_)));

    let char_err: TineError = "two".parse::<char>().unwrap_err().into();
    assert!(matches!(char_err, TineError::InvalidInput(_)));

    fn convert_infallible(
        res: std::result::Result<i32, std::convert::Infallible>,
    ) -> tine_std::Result<i32> {
        Ok(res?)
    }
    assert_eq!(convert_infallible(Ok(7)).unwrap(), 7);
}

#[test]
fn collections_or_default_and_iterator_traits() {
    use std::iter::FusedIterator;

    let mut map: HashMap<String, Vec<i32>> = HashMap::new();
    map.entry("a".to_string()).or_default().push(1);
    map.entry("a".to_string()).or_default().push(2);
    assert_eq!(map.get("a"), Some(&vec![1, 2]));

    #[derive(Debug, PartialEq, Eq, Hash)]
    struct NonCloneKey(i32);

    let mut nc_map = HashMap::new();
    nc_map.insert(NonCloneKey(1), "one");
    nc_map.insert(NonCloneKey(2), "two");
    let mut map_iter = (&nc_map).into_iter();
    assert_eq!(map_iter.len(), 2);
    assert_eq!(map_iter.size_hint(), (2, Some(2)));
    let map_iter_clone = map_iter.clone();
    assert_eq!(map_iter_clone.len(), 2);
    fn assert_exact_fused<I: ExactSizeIterator + FusedIterator>(_it: &I) {}
    assert_exact_fused(&map_iter);
    let _dbg = format!("{map_iter:?}");
    assert!(map_iter.next().is_some());
    assert!(map_iter.next().is_some());
    assert!(map_iter.next().is_none());
    assert!(map_iter.next().is_none());

    let mut map_into = nc_map.into_iter();
    assert_exact_fused(&map_into);
    assert_eq!(map_into.len(), 2);
    assert!(map_into.next().is_some());
    assert_eq!(map_into.len(), 1);

    let set: HashSet<i32> = [10, 20, 30, 20].into_iter().collect();
    assert_eq!(set.len(), 3);
    let mut set_iter = (&set).into_iter();
    assert_exact_fused(&set_iter);
    let set_iter_clone = set_iter.clone();
    assert_eq!(set_iter_clone.len(), 3);
    let _dbg_s = format!("{set_iter:?}");
    assert_eq!(set_iter.len(), 3);
    assert_eq!(set_iter.next(), Some(&10));
    assert_eq!(set_iter.len(), 2);

    let mut set_into = set.into_iter();
    assert_exact_fused(&set_into);
    assert_eq!(set_into.len(), 3);
    assert_eq!(set_into.next(), Some(10));
    assert_eq!(set_into.len(), 2);
}

#[test]
fn diff_apply_patch_trailing_newline_empty_and_checked_cursor() {
    use tine_std::diff::{apply_patch, unified_diff};

    // Removing trailing newline
    let p_drop_nl = unified_diff("a\n", "a", "a.txt", "a.txt");
    assert_eq!(apply_patch("a\n", &p_drop_nl).unwrap(), "a");

    // Adding trailing newline
    let p_add_nl = unified_diff("a", "a\n", "a.txt", "a.txt");
    assert_eq!(apply_patch("a", &p_add_nl).unwrap(), "a\n");

    // Deleting unterminated last line
    let p_del_last = unified_diff("a\nb", "a\n", "a.txt", "a.txt");
    assert_eq!(apply_patch("a\nb", &p_del_last).unwrap(), "a\n");

    // Replacing earlier line while preserving no trailing newline
    let p_rep = unified_diff("a\nb", "x\nb", "a.txt", "a.txt");
    assert_eq!(apply_patch("a\nb", &p_rep).unwrap(), "x\nb");

    // Adding to empty without trailing newline vs with trailing newline
    let p_empty_no_nl = unified_diff("", "hello", "a.txt", "a.txt");
    assert_eq!(apply_patch("", &p_empty_no_nl).unwrap(), "hello");
    let p_empty_nl = unified_diff("", "hello\n", "a.txt", "a.txt");
    assert_eq!(apply_patch("", &p_empty_nl).unwrap(), "hello\n");

    // Emptying a file with trailing newline must return "" (not "\n")
    let p_clear = unified_diff("hello\n", "", "a.txt", "a.txt");
    assert_eq!(apply_patch("hello\n", &p_clear).unwrap(), "");

    // Checked cursor arithmetic rejects out-of-range / isize-wrapping hunk start
    let huge_patch = "@@ -18446744073709551615,1 +1,1 @@\n-a\n+b\n";
    assert!(matches!(apply_patch("a\n", huge_patch), Err(TineError::Patch(_))));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn fs_confinement_rejects_dangling_escaping_and_prefix_traps() {
    let tmp = std::env::temp_dir().join(format!("tine_fs_conf_{}", std::process::id()));
    let root = tmp.join("root");
    let evil = tmp.join("root_evil");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::create_dir_all(&evil).unwrap();
    std::fs::write(root.join("sub/ok.txt"), "ok").unwrap();
    std::fs::write(evil.join("secret.txt"), "secret").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(evil.join("secret.txt"), root.join("prefix_trap")).unwrap();
        std::os::unix::fs::symlink(evil.join("missing.txt"), root.join("dangling_link")).unwrap();
        std::os::unix::fs::symlink(root.join("sub/ok.txt"), root.join("confined_link")).unwrap();
    }

    assert!(tine_std::path::fs_confinement::resolve_confined_fs(&root, "sub/ok.txt", true).is_ok());
    assert!(matches!(
        tine_std::path::fs_confinement::resolve_confined_fs(&root, "missing.txt", true),
        Err(TineError::NotFound(_))
    ));
    assert!(tine_std::path::fs_confinement::resolve_confined_fs(&root, "missing.txt", false).is_ok());
    assert!(matches!(
        tine_std::path::fs_confinement::verify_path_chain(&root, &evil.join("secret.txt")),
        Err(TineError::PermissionDenied(_))
    ));

    #[cfg(unix)]
    {
        assert!(matches!(
            tine_std::path::fs_confinement::resolve_confined_fs(&root, "prefix_trap", false),
            Err(TineError::PermissionDenied(_))
        ));
        assert!(matches!(
            tine_std::path::fs_confinement::resolve_confined_fs(&root, "dangling_link", false),
            Err(TineError::PermissionDenied(_))
        ));
        assert!(
            tine_std::path::fs_confinement::resolve_confined_fs(&root, "confined_link", true)
                .is_ok()
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(feature = "sim")]
#[test]
fn sim_host_c1_c2_c7_hardening_and_work_snapshot() {
    use tine_std::host::{HostBackend, HostRequest, SimHostSnapshot};

    let repo = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    std::fs::create_dir_all(repo.path().join("real_sub")).unwrap();
    std::fs::write(repo.path().join("real_sub/ok.txt"), "inside").unwrap();
    std::fs::write(outside.path().join("secret.txt"), "outside").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            outside.path().join("secret.txt"),
            repo.path().join("escape.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("missing.txt"),
            repo.path().join("dangling.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), repo.path().join("escape_dir")).unwrap();
        std::os::unix::fs::symlink(
            repo.path().join("real_sub/ok.txt"),
            repo.path().join("confined_link.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(repo.path().join("real_sub"), repo.path().join("loop_dir"))
            .unwrap();
    }

    // C7: plain-text transcript_initial wraps cleanly as 1-element TranscriptTurn array
    let fx = SimFixture {
        transcript_initial: "plain text prompt".to_string(),
        agents: vec![AgentReplyRule {
            prompt_contains: String::new(),
            found: false,
            summary: "ok".to_string(),
            text: "ok".to_string(),
            status: "ok".to_string(),
            ok: true,
            data: JsonValue::Null,
        }],
        exec: vec![ExecReplyRule {
            cmd_contains: String::new(),
            exit_code: 0,
            stdout: "done\n".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };

    let sim = Arc::new(SimHost::new(repo.path(), fx).unwrap());
    let cx = Cx::from_backend(sim.clone());

    block_on(async {
        let turns = cx.transcript.read().await.unwrap();
        assert_eq!(turns.len(), 1);
        assert_eq!(turns[0].id, "t0");
        assert_eq!(turns[0].role, "user");
        assert_eq!(
            turns[0].parts,
            vec![JsonValue::String("plain text prompt".to_string())]
        );
        let st = cx.transcript.stats().await.unwrap();
        assert_eq!(st.stats.get("turns").and_then(|v| v.as_u64()), Some(1));

        // C1: large u64 wire args do not wrap to negative i64
        let _h = cx
            .agents
            .spawn(Task::new("big-budget").budget_microusd(u64::MAX))
            .await
            .unwrap();
        let _er = cx
            .exec
            .run("echo", Some(ExecOpts::new().timeout_ms(u64::MAX)))
            .await
            .unwrap();

        // C2: symlink & dangling symlink & read_dir / glob handling
        #[cfg(unix)]
        {
            assert!(matches!(
                cx.repo.exists("dangling.txt").await,
                Err(TineError::PermissionDenied(_))
            ));
            assert!(matches!(
                cx.repo.read_to_string("escape.txt").await,
                Err(TineError::PermissionDenied(_))
            ));
            assert!(matches!(
                cx.repo.subdir("escape_dir").await,
                Err(TineError::PermissionDenied(_))
            ));
            assert_eq!(
                cx.repo.read_to_string("confined_link.txt").await.unwrap(),
                "inside"
            );
            let dir_entries = cx.repo.read_dir(".").await.unwrap();
            let names: Vec<&str> = dir_entries.iter().map(|e| e.name.as_str()).collect();
            assert!(!names.contains(&"escape.txt"));
            assert!(!names.contains(&"dangling.txt"));
            assert!(!names.contains(&"escape_dir"));
            assert!(names.contains(&"confined_link.txt"));
            let cl_entry = dir_entries
                .iter()
                .find(|e| e.name == "confined_link.txt")
                .unwrap();
            assert!(cl_entry.is_file);

            let globbed = cx.repo.glob("**/*.txt").await.unwrap();
            assert!(globbed.contains(&"confined_link.txt".to_string()));
            assert!(globbed.contains(&"real_sub/ok.txt".to_string()));
        }

        // C7: cx.work files & empty directories persist across SimHostSnapshot export/restore
        cx.work.create_dir_all("empty_dir").await.unwrap();
        cx.work.write("notes/a.txt", "work-data").await.unwrap();
        cx.work
            .write_bytes("bin/data.bin", &[0x00, 0xff, 0x10])
            .await
            .unwrap();
    });

    // Check C1 wire serialization in call log
    let log = sim.take_log();
    let spawn_rec = log
        .records
        .iter()
        .find(|r| r.capability == "agents" && r.method == "spawn")
        .unwrap();
    assert_eq!(
        spawn_rec.args["budget_microusd"].as_str(),
        Some("18446744073709551615")
    );
    let exec_rec = log
        .records
        .iter()
        .find(|r| r.capability == "exec" && r.method == "run")
        .unwrap();
    assert_eq!(
        exec_rec.args["opts"]["timeout_ms"].as_str(),
        Some("18446744073709551615")
    );

    // Check C1 reply overflow guard (duration_ms > i64::MAX errors cleanly instead of wrapping)
    let bad_fx = SimFixture {
        exec: vec![ExecReplyRule {
            cmd_contains: String::new(),
            duration_ms: Some(u64::MAX),
            ..Default::default()
        }],
        ..Default::default()
    };
    let bad_sim = SimHost::new_unmounted(bad_fx, Default::default()).unwrap();
    let bad_res = bad_sim.call(HostRequest {
        capability: "exec".into(),
        method: "run".into(),
        args: {
            let mut m = tine_std::collections::BTreeMap::new();
            m.insert("command".into(), JsonValue::String("echo".into()));
            JsonValue::Object(m)
        },
    });
    assert!(matches!(bad_res, Err(TineError::InvalidInput(_))));

    // Export snapshot & restore -> cx.work files + empty_dir survive
    let snap = sim.export_snapshot().unwrap();
    let snap_val = serde_json::to_value(&snap).unwrap();
    let restored = SimHost::from_snapshot(snap).unwrap();
    let cx_r = Cx::from_backend(Arc::new(restored));
    block_on(async {
        assert_eq!(
            cx_r.work.read_to_string("notes/a.txt").await.unwrap(),
            "work-data"
        );
        assert_eq!(
            cx_r.work.read("bin/data.bin").await.unwrap(),
            vec![0x00, 0xff, 0x10]
        );
        assert!(cx_r.work.metadata("empty_dir").await.unwrap().is_dir);
    });

    // Backwards compatibility: snapshot JSON without work_files / work_dirs deserializes cleanly
    let mut legacy_obj = snap_val.as_object().unwrap().clone();
    legacy_obj.remove("work_files");
    legacy_obj.remove("work_dirs");
    let legacy_snap: SimHostSnapshot =
        serde_json::from_value(serde_json::Value::Object(legacy_obj)).unwrap();
    assert!(legacy_snap.work_files.is_empty());
    assert!(legacy_snap.work_dirs.is_empty());
    assert!(SimHost::from_snapshot(legacy_snap).is_ok());
}
