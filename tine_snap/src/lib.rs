#![forbid(unsafe_code)]

//! `tine_snap` — Versioned binary VM snapshots, V1→V2 migrations, HMAC-SHA256
//! harness authentication helpers, and deterministic JSONL host-call replay.

pub mod auth;
pub mod codec;
pub mod error;
pub mod migrate;
pub mod replay;

pub use auth::{HMAC_PREFIX, sign_snapshot, verify_snapshot};
pub use codec::{
    LATEST_VERSION, MAGIC, PendingHostCallMeta, SnapshotMeta, VERSION_V1, VERSION_V2,
    decode_and_migrate, decode_latest, encode_v1, encode_v2, inspect, restore_vm, snapshot_vm,
};
pub use error::SnapError;
pub use migrate::{migrate_to_latest, migrate_v1_to_v2};
pub use replay::{ReplaySession, read_replay_jsonl, write_replay_jsonl};
