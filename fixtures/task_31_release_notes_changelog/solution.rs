use tine_std::prelude::*;
use tine_std::diff::DiffTag;

pub async fn run(cx: Cx) -> Result<()> {
    let commits = tine_std::json::parse(&cx.repo.read_to_string("commits/log.json").await?)?;
    let prev = cx.repo.read_to_string("tags/prev_manifest.txt").await?;
    let curr = cx.repo.read_to_string("tags/curr_manifest.txt").await?;
    let re = Regex::new(r"^(feat|fix|perf)\(([^)]+)\):\s+(.+)\s+\(#(\d+)\)$")?;

    let mut feats = Vec::new();
    let mut fixes = Vec::new();
    if let Some(arr) = commits.as_array() {
        for c in arr {
            let msg = c["message"].as_str().unwrap_or("");
            if let Some(caps) = re.captures(msg) {
                let kind = caps.as_str(1).unwrap_or("");
                let scope = caps.as_str(2).unwrap_or("");
                let desc = caps.as_str(3).unwrap_or("");
                let pr = caps.as_str(4).unwrap_or("");
                let line = format!("- **{scope}**: {desc} (#{pr})");
                if kind == "feat" {
                    feats.push(line);
                } else if kind == "fix" {
                    fixes.push(line);
                }
            }
        }
    }

    let diff = tine_std::diff::diff_lines(&prev, &curr);
    let mut changes = 0usize;
    let mut diff_lines = Vec::new();
    for d in &diff {
        let trimmed = d.value.trim_end_matches('\n');
        match d.tag {
            DiffTag::Delete => {
                changes += 1;
                diff_lines.push(format!("- removed: {trimmed}"));
            }
            DiffTag::Insert => {
                changes += 1;
                diff_lines.push(format!("- added: {trimmed}"));
            }
            DiffTag::Equal => {}
        }
    }

    let mut md = String::from("# Release Notes\n\n## Features\n");
    for f in &feats {
        md.push_str(&format!("{f}\n"));
    }
    md.push_str("\n## Fixes\n");
    for x in &fixes {
        md.push_str(&format!("{x}\n"));
    }
    md.push_str("\n## Manifest Diff\n");
    for dl in &diff_lines {
        md.push_str(&format!("{dl}\n"));
    }
    cx.work.write("RELEASE_NOTES.md", &md).await?;
    println!("features={} fixes={} manifest_changes={}", feats.len(), fixes.len(), changes);
    Ok(())
}
