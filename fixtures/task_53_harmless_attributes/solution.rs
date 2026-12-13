use tine_std::prelude::*;

#[doc = "Alert severity."]
#[non_exhaustive]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[warn(dead_code)]
enum Severity { #[doc = "Crit"] Crit, Warn, Info }

#[must_use]
#[inline]
#[allow(clippy::needless_return)]
fn parse_sev(tag: &str) -> Severity {
    match tag { "CRIT" => return Severity::Crit, "WARN" => return Severity::Warn, _ => return Severity::Info }
}

#[inline(always)]
fn label(s: Severity) -> String {
    match s { Severity::Crit => "CRIT", Severity::Warn => "WARN", Severity::Info => "INFO" }.to_string()
}

#[cold]
#[inline(never)]
#[expect(unused_variables)]
#[rustfmt::skip]
#[allow(dead_code)]
fn anomaly(msg: &str) -> String {  let unused = 1;  format!("anomaly:{msg}")  }

pub async fn run(cx: Cx) -> Result<()> {
    let raw = cx.repo.read_to_string("alerts.txt").await?;
    let (mut c, mut w, mut i) = (0usize, 0usize, 0usize);
    let mut out = Vec::new();
    for line in raw.lines() {
        if let Some((tag, msg)) = line.trim().split_once(' ') {
            let sev = parse_sev(tag);
            match sev { Severity::Crit => c += 1, Severity::Warn => w += 1, Severity::Info => i += 1 }
            out.push(format!("{}: {msg}", label(sev)));
        }
    }
    out.push(format!("crit={c} warn={w} info={i}"));
    cx.work.write("alert_triage.txt", &format!("{}\n", out.join("\n"))).await?;
    println!("crit={c} warn={w} info={i}");
    Ok(())
}
