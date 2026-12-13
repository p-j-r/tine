use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let events: Vec<String> = cx.repo.glob("k8s_events/*.json").await?;
    let limits = tine_std::json::parse(&cx.repo.read_to_string("pod_limits/limits.json").await?)?;
    let mut oom_total = 0usize;
    let mut urgent_info: Vec<(String, String, i64)> = Vec::new();
    let mut handles = Vec::new();

    for path in &events {
        let ev = tine_std::json::parse(&cx.repo.read_to_string(path).await?)?;
        let reason = ev["reason"].as_str().unwrap_or("");
        if reason == "OOMKilled" {
            oom_total += 1;
            let pod = ev["pod"].as_str().unwrap_or("unknown").to_string();
            let restarts = ev["restarts"].as_i64().unwrap_or(0);
            let lim = limits[pod.as_str()].as_str().unwrap_or("unknown").to_string();
            if restarts >= 3 {
                let task = Task::new(format!("Right-size OOMKilled pod {pod} currently at {lim} ({restarts} restarts)"))
                    .budget_microusd(200_000);
                handles.push(cx.agents.spawn(task).await?);
                urgent_info.push((pod, lim, restarts));
            }
        }
    }

    let reports = join_all(handles).await;
    let mut lines = Vec::new();
    for (idx, res) in reports.iter().enumerate() {
        let (pod, lim, restarts) = &urgent_info[idx];
        if let Ok(rep) = res {
            lines.push(format!("URGENT {pod} (limit={lim} restarts={restarts}): {}", rep.summary()));
        }
    }
    let mut body = lines.join("\n");
    body.push('\n');
    cx.work.write("oom_triage.txt", &body).await?;
    println!("oom_pods={} urgent={}", oom_total, urgent_info.len());
    Ok(())
}
