use std::error::Error;
use std::fmt;
use tine_std::prelude::*;

#[derive(Debug)]
struct PacketErr {
    line: usize,
    msg: String,
}

impl fmt::Display for PacketErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

impl Error for PacketErr {}

impl From<PacketErr> for TineError {
    fn from(e: PacketErr) -> TineError {
        TineError::InvalidInput(e.to_string())
    }
}

fn parse_pkt(i: usize, r: &[String]) -> std::result::Result<(String, i8, u16, i128, f32), PacketErr> {
    let e = |m: &str| PacketErr { line: i, msg: m.to_string() };
    Ok((
        r[1].clone(),
        r[2].parse::<i8>().map_err(|_| e("i8"))?,
        r[3].parse::<u16>().map_err(|_| e("u16"))?,
        r[4].parse::<i128>().map_err(|_| e("i128"))?,
        r[5].parse::<f32>().map_err(|_| e("f32"))?,
    ))
}

pub async fn run(cx: Cx) -> Result<()> {
    let raw = cx.repo.read_to_string("packets.csv").await?;
    let rows = tine_std::csv::parse(&raw)?;
    let (mut sum_i, mut sum_u, mut wide, mut off, mut psum, mut last_f) =
        (0i128, 0u128, 0i16, 0isize, 0u32, 0.0f32);
    let mut lines = Vec::new();
    for (idx, row) in rows.iter().skip(1).enumerate() {
        let (tag, d, port, nano, sc) = parse_pkt(idx + 1, row)?;
        let sat = d.saturating_sub(10);
        wide = wide.saturating_add(d as i16);
        off += (d as isize) - 1;
        let prt = u16::from_le_bytes(port.to_le_bytes());
        psum += prt as u32;
        sum_i += nano;
        sum_u += nano.unsigned_abs();
        last_f = sc;
        lines.push(format!("{tag}:sat={sat} wide={wide} isize={off} port={prt} nano={nano} scale={sc}"));
    }
    let n = rows.len().saturating_sub(1);
    lines.push(format!("packets={n} sum_i128={sum_i} abs_u128={sum_u} port_sum={psum} last_f32={last_f}"));
    cx.work.write("numeric_summary.txt", &format!("{}\n", lines.join("\n"))).await?;
    println!("packets={n} sum_i128={sum_i} last_f32={last_f}");
    Ok(())
}
