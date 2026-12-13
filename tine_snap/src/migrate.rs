use crate::codec::{
    VERSION_V1, VERSION_V2, decode_latest, decode_v1_for_migration, encode_v2,
    verify_and_split_payload,
};
use crate::error::SnapError;

/// Upgrades a V1 snapshot blob to V2 by synthesizing `PathTable::all_vm(fn_count)`
/// and computing a fresh V2 BLAKE3 trailer.
///
/// Rejects non-V1 snapshots with [`SnapError::UnsupportedVersion`].
pub fn migrate_v1_to_v2(v1_bytes: &[u8], fn_count: usize) -> Result<Vec<u8>, SnapError> {
    let data = decode_v1_for_migration(v1_bytes, fn_count)?;
    encode_v2(&data)
}

/// Validates and upgrades any supported snapshot version to [`crate::codec::LATEST_VERSION`].
///
/// - V1 snapshots are migrated to V2 with `PathTable::all_vm(fn_count)`.
/// - V2 snapshots are fully validated and returned unchanged.
/// - Unknown or future versions are rejected with [`SnapError::UnsupportedVersion`].
pub fn migrate_to_latest(bytes: &[u8], fn_count: usize) -> Result<Vec<u8>, SnapError> {
    let (version, _) = verify_and_split_payload(bytes)?;
    match version {
        VERSION_V1 => migrate_v1_to_v2(bytes, fn_count),
        VERSION_V2 => {
            let _ = decode_latest(bytes)?;
            Ok(bytes.to_vec())
        }
        other => Err(SnapError::UnsupportedVersion(other)),
    }
}
