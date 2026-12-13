use crate::codec::{
    VERSION_V1, VERSION_V2, VERSION_V3, decode_latest, decode_v1_for_migration,
    decode_v2_for_migration, encode_v2, encode_v3, verify_and_split_payload,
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

/// Upgrades a V2 snapshot blob to V3 and computes a fresh V3 BLAKE3 trailer.
///
/// Rejects non-V2 snapshots with [`SnapError::UnsupportedVersion`].
pub fn migrate_v2_to_v3(v2_bytes: &[u8]) -> Result<Vec<u8>, SnapError> {
    let data = decode_v2_for_migration(v2_bytes)?;
    encode_v3(&data)
}

/// Validates and upgrades any supported snapshot version to [`crate::codec::LATEST_VERSION`] (V3).
///
/// - V1 snapshots are migrated to V2 with `PathTable::all_vm(fn_count)` and then to V3.
/// - V2 snapshots are migrated to V3.
/// - V3 snapshots are fully validated and returned unchanged.
/// - Unknown or future versions are rejected with [`SnapError::UnsupportedVersion`].
pub fn migrate_to_latest(bytes: &[u8], fn_count: usize) -> Result<Vec<u8>, SnapError> {
    let (version, _) = verify_and_split_payload(bytes)?;
    match version {
        VERSION_V1 => {
            let v2_bytes = migrate_v1_to_v2(bytes, fn_count)?;
            migrate_v2_to_v3(&v2_bytes)
        }
        VERSION_V2 => migrate_v2_to_v3(bytes),
        VERSION_V3 => {
            let _ = decode_latest(bytes)?;
            Ok(bytes.to_vec())
        }
        other => Err(SnapError::UnsupportedVersion(other)),
    }
}
