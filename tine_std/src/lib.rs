#![forbid(unsafe_code)]

//! `tine_std` — Deterministic, capability-only standard library for Tine programs.
//!
//! Every Tine program is valid Rust compiled against this crate. Core modules
//! (`collections`, `error`, `json`, `regex`, `diff`, `path`, `csv`, `hash`, `cx`)
//! contain no ambient I/O and compile on any target including `wasm32-unknown-unknown`
//! when built with `--no-default-features`.

pub mod collections;
pub mod csv;
pub mod cx;
pub mod diff;
pub mod error;
pub mod hash;
pub mod host;
pub mod json;
pub mod path;
pub mod prelude;
pub mod regex;
pub mod reply_schema;

pub use error::{Result, TineError};
pub use tine_proto::CapProfile;
