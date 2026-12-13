use tine_std::prelude::*;

pub async fn run(cx: Cx) -> Result<()> {
    let req_cap = cx.repo.file("spec/requirements.txt").await?.read_only();
    let task = Task::new(format!("Draft rollout plan from {}", req_cap.path()))
        .budget_microusd(400_000)
        .grant(req_cap);
    let handle = cx.agents.spawn(task).await?;
    let constraints = cx.repo.read_to_string("spec/constraints.txt").await?;
    cx.agents.send(&handle, format!("Apply constraints:\n{constraints}")).await?;
    let rep = cx.agents.wait(&handle).await?;
    let body = format!("status={}\nsummary={}\ntext={}\n", rep.status(), rep.summary(), rep.text());
    cx.work.write("steered_result.txt", &body).await?;
    println!("status={} ok={}", rep.status(), rep.ok());
    Ok(())
}
