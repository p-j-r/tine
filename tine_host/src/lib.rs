#![forbid(unsafe_code)]

//! `tine_host` — Reference implementation of the `eh-tine` host protocol (Appendix A.4,
//! §2.2 framed wire format), local capability sandbox (`repo`, `work`, `clock`, `rand`),
//! CoW overlays, and shared library `ModuleRegistry`.

pub mod frame;
pub mod local_caps;
pub mod modules;
pub mod overlay;
pub mod server;

pub use frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec,
    FrameError, FrameLimits, PROTOCOL_NAME, PROTOCOL_VERSION, PROTOCOL_VERSION_CBOR,
    PROTOCOL_VERSION_JSON, RawFrame, WireEncoding, check_json_depth,
};
pub use tine_proto::{check_cbor_depth, decode_cbor, encode_cbor};
pub use local_caps::{
    DEFAULT_CLOCK_SEED, DEFAULT_RAND_SEED, LocalCaps, LocalCapsConfig, is_local_capability,
    validate_relative_path,
};
pub use modules::{ModuleEntry, ModuleFetchCallback, ModuleRegistry, compute_module_hash};
pub use overlay::{
    BLAKE3_PREFIX, BLOCKED_VCS_METADATA_DIRS, CommitOptions, CommitStats, DEFAULT_MAX_OVERLAY_BYTES,
    DEFAULT_MAX_OVERLAY_ENTRIES, FsBlobStore, MemoryBlobStore, OVERLAY_MANIFEST_VERSION,
    OverlayBlobStore, OverlayDiffEntry, OverlayEntry, OverlayFs, OverlayGrantConfig,
    OverlayManifest, OverlayRestoreError, commit_manifest_to, commit_manifest_to_with_options,
    compute_tree_hash, hydrate_vc_replay_log, path_touches_vcs_metadata, validate_blake3_hash,
};
pub use server::{
    CapProfile, CheckDiagnostic, FsGrantConfig, GrantConfig, HostLimits, HostServer,
    HostServerConfig, VcGrantConfig, serve_nouse_stdio, serve_stdio, serve_stdio_default,
};
