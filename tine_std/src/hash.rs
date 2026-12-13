use sha2::{Digest, Sha256};

/// Compute lowercase hex SHA-256 digest of raw bytes.
pub fn sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// Compute lowercase hex SHA-256 digest of UTF-8 text.
pub fn sha256_str(text: &str) -> String {
    sha256(text.as_bytes())
}

/// Compute lowercase hex BLAKE3 digest of raw bytes.
pub fn blake3(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

/// Compute lowercase hex BLAKE3 digest of UTF-8 text.
pub fn blake3_str(text: &str) -> String {
    blake3(text.as_bytes())
}
