use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let repo = cx.vc.repo("demo-app").await?;
    let tree = repo.at("main@tip").await?;

    // 1. List files in `src/`
    let src_entries = tree.list("src").await?;

    // 2. Read raw bytes from `src/db.rs` and hash them
    let db_bytes = tree.read("src/db.rs").await?;
    let db_blake3 = tine_std::hash::blake3(&db_bytes);

    // 3. Search for dynamic SQL formatting under `src`
    let hits = tree
        .search(r"format!", Some(vec!["src".to_string()]))
        .await?;

    // 4. Compute unified diff between `main@1` and `main@tip` (covers added & deleted `/dev/null` headers)
    let diff_text = tree.diff("main@1", "main@tip").await?;

    // 5. Inspect path-filtered commit history for `src/db.rs`
    let before_log = tree.log(Some("src/db.rs"), 10).await?;

    // 6. Commit an in-memory parameterized fix without mutating any disk state
    let patched_src = "pub fn find_user(_id: i64) -> &'static str {\n    \"SELECT id, email FROM users WHERE id = $1\"\n}\n";
    let rev_ref = tree
        .commit(CommitReq {
            base_rev: "main@tip".to_string(),
            change_id: "chg-demo-fix".to_string(),
            expected_change_rev: String::new(),
            edits: vec![VcEdit {
                path: "src/db.rs".to_string(),
                content: Some(patched_src.to_string().into_bytes()),
            }],
            description: "Parameterize SQL lookup in src/db.rs".to_string(),
        })
        .await?;

    let after_log = tree.log(Some("src/db.rs"), 10).await?;
    let post_diff = tree.diff("main@tip", &rev_ref.rev_id).await?;

    println!(
        "entries={} read_bytes={} blake3={} hits={} diff_added={} diff_deleted={} log_before={} log_after={} commit={} post_diff={}",
        src_entries.len(),
        db_bytes.len(),
        db_blake3,
        hits.len(),
        diff_text.contains("--- /dev/null"),
        diff_text.contains("+++ /dev/null"),
        before_log.len(),
        after_log.len(),
        rev_ref.rev_id,
        post_diff.contains("WHERE id = $1"),
    );
    Ok(())
}
