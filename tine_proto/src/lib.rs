#![forbid(unsafe_code)]

//! `tine_proto` — Lightweight wire protocol, capability profiles, and Wot helpers for `eh-tine`.
//!
//! Provides the §2.2 framed wire codec (JSON and optional Erlang External Term Format),
//! capability profile bitmasks (`CapProfile`), Wot path/error helpers, and typed protocol
//! request/grant structures with zero compiler, VM, or filesystem test dependencies.

pub mod etf;
pub mod frame;
pub mod profile;
pub mod protocol;
pub mod wot;

pub use etf::{decode_etf, encode_etf};
pub use frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec,
    FrameError, FrameLimits, PROTOCOL_NAME, PROTOCOL_VERSION, RawFrame, ReadFrameOutcome,
    RecoverableFrameError, WireEncoding, check_json_depth,
};
pub use profile::CapProfile;
pub use protocol::{
    CheckDiagnostic, CheckReq, DEFAULT_CLOCK_SEED, DEFAULT_MAX_OVERLAY_BYTES,
    DEFAULT_MAX_OVERLAY_ENTRIES, DEFAULT_RAND_SEED, GrantConfig, HostLimits, ModuleReplyMsg,
    OVERLAY_MANIFEST_VERSION, OverlayCommitReq, OverlayEntry, OverlayGrantConfig, OverlayManifest,
    RestoreReq, ResumeReplyMsg, ResumeReq, SessionIdReq, StartReq, VcGrantConfig,
};
pub use wot::{
    DEFAULT_PROTECTED_VC_PATHS, WotErrorKind, default_protected_vc_paths, is_protected_vc_path,
    is_protected_vc_path_with, map_wot_error_code, normalize_relative_path,
};
