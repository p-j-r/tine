#![forbid(unsafe_code)]

//! `tine_host` — Reference implementation of the `eh-tine` host protocol (Appendix A.4,
//! §2.2 framed wire format), local capability sandbox (`repo`, `work`, `clock`, `rand`),
//! T7 shared library `ModuleRegistry`, and T7 §4.5 compiled fast path with shadow verification.

pub mod fastpath;
pub mod frame;
pub mod local_caps;
pub mod modules;
pub mod overlay;
pub mod server;

pub use fastpath::{
    BugReport, CompiledArtifact, CompiledHelperRunner, CompiledHelperSpec,
    DEFAULT_FASTPATH_FUEL_LIMIT, DEFAULT_FASTPATH_MAX_MEMORY_BYTES, DEFAULT_FASTPATH_TIMEOUT_MS,
    DEFAULT_MIN_CALL_FUEL, DEFAULT_MIN_RUN_SHARE, DEFAULT_SHADOW_CALLS, FastPathCandidate,
    FastPathConfig, FastPathManager, FastPathStats, HostFastPathHandler, RustcFastPathRunner,
    ShadowOutcome, ShadowResultRecord, ShadowVerifier, SourceBundle, compute_cache_key,
    default_fastpath_cache_dir, detect_candidates, extract_fn_and_callee_sources, run_fn_in_vm,
    rustc_version_string, validate_or_create_private_cache_dir,
};
#[cfg(feature = "wasm-fastpath")]
pub use fastpath::WasmFastPathRunner;
pub use frame::{
    DEFAULT_MAX_CHUNK_BYTES, DEFAULT_MAX_FRAME_BYTES, DEFAULT_MAX_JSON_DEPTH, FrameCodec,
    FrameError, FrameLimits, PROTOCOL_NAME, PROTOCOL_VERSION, RawFrame, WireEncoding,
    check_json_depth,
};
pub use local_caps::{
    DEFAULT_CLOCK_SEED, DEFAULT_RAND_SEED, LocalCaps, LocalCapsConfig, is_local_capability,
    validate_relative_path,
};
pub use modules::{ModuleEntry, ModuleFetchCallback, ModuleRegistry, compute_module_hash};
pub use overlay::{
    BLAKE3_PREFIX, CommitStats, DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_ENTRIES,
    FsBlobStore, MemoryBlobStore, OVERLAY_MANIFEST_VERSION, OverlayBlobStore, OverlayDiffEntry,
    OverlayEntry, OverlayFs, OverlayGrantConfig, OverlayManifest, OverlayRestoreError,
    commit_manifest_to, compute_tree_hash, hydrate_vc_replay_log, validate_blake3_hash,
};
pub use server::{
    CapProfile, CheckDiagnostic, GrantConfig, HostLimits, HostServer, HostServerConfig,
    VcGrantConfig, serve_nouse_stdio, serve_stdio, serve_stdio_default,
};
