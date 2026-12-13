use std::fmt;
use std::ops::{Add, AddAssign, Index, Neg, Sub};
use tine_std::prelude::*;

#[derive(Copy, Clone, PartialEq, Eq)]
struct Vec2 { x: i64, y: i64 }

impl fmt::Display for Vec2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&format!("({},{})", self.x, self.y))
    }
}

impl fmt::Debug for Vec2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vec2").field("x", &self.x).field("y", &self.y).finish()
    }
}

impl Add for Vec2 {
    type Output = Vec2;
    fn add(self, r: Vec2) -> Vec2 { Vec2 { x: self.x + r.x, y: self.y + r.y } }
}

impl Sub for Vec2 {
    type Output = Vec2;
    fn sub(self, r: Vec2) -> Vec2 { Vec2 { x: self.x - r.x, y: self.y - r.y } }
}

impl AddAssign for Vec2 {
    fn add_assign(&mut self, r: Vec2) { self.x += r.x; self.y += r.y; }
}

impl Neg for Vec2 {
    type Output = Vec2;
    fn neg(self) -> Vec2 { Vec2 { x: -self.x, y: -self.y } }
}

impl Index<usize> for Vec2 {
    type Output = i64;
    fn index(&self, i: usize) -> &i64 { if i == 0 { &self.x } else { &self.y } }
}

#[derive(Clone)]
struct RingLog { v: Vec<Vec2> }
struct RingIter { v: Vec<Vec2>, a: usize, b: usize }

impl Iterator for RingIter {
    type Item = Vec2;
    fn next(&mut self) -> Option<Vec2> {
        if self.a >= self.b { return None; }
        let x = self.v[self.a];
        self.a += 1;
        Some(x)
    }
}

impl DoubleEndedIterator for RingIter {
    fn next_back(&mut self) -> Option<Vec2> {
        if self.a >= self.b { return None; }
        self.b -= 1;
        Some(self.v[self.b])
    }
}

impl ExactSizeIterator for RingIter {
    fn len(&self) -> usize { self.b.saturating_sub(self.a) }
}

impl IntoIterator for RingLog {
    type Item = Vec2;
    type IntoIter = RingIter;
    fn into_iter(self) -> RingIter { let n = self.v.len(); RingIter { v: self.v, a: 0, b: n } }
}

impl IntoIterator for &RingLog {
    type Item = Vec2;
    type IntoIter = RingIter;
    fn into_iter(self) -> RingIter { let n = self.v.len(); RingIter { v: self.v.clone(), a: 0, b: n } }
}

impl FromIterator<Vec2> for RingLog {
    fn from_iter<I: IntoIterator<Item = Vec2>>(it: I) -> Self {
        let mut v = Vec::new();
        for x in it { v.push(x); }
        Self { v }
    }
}

pub async fn run(cx: Cx) -> Result<()> {
    let raw = cx.repo.read_to_string("vectors.txt").await?;
    let mut parsed = Vec::new();
    for line in raw.lines() {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() == 3 {
            parsed.push(Vec2 { x: p[1].parse().unwrap_or(0), y: p[2].parse().unwrap_or(0) });
        }
    }
    let log: RingLog = parsed.into_iter().collect();
    let mut tot = Vec2 { x: 0, y: 0 };
    let mut out = Vec::new();
    for v in &log {
        tot += v;
        out.push(format!("item={:>8} coords=({},{})", v, v[0], v[1]));
    }
    let n = (&log).into_iter().len();
    let rev: Vec<Vec2> = log.into_iter().rev().collect();
    out.push(format!("sum={:?} neg={} delta={}", tot, -tot, tot - Vec2 { x: 2, y: 3 }));
    out.push(format!("count={n} rev_first={}", rev[0]));
    cx.work.write("vec_report.txt", &format!("{}\n", out.join("\n"))).await?;
    println!("count={n} sum={tot} rev_first={}", rev[0]);
    Ok(())
}
