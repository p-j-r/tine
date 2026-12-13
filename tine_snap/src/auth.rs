use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Prefix for canonical HMAC-SHA256 snapshot authentication tags (`§2.3`, Appendix A.5).
pub const HMAC_PREFIX: &str = "hmac-sha256:";

type HmacSha256 = Hmac<Sha256>;

/// Computes an authentication tag `"hmac-sha256:<64-lowercase-hex>"` over `snapshot_bytes`
/// using the harness brain's `secret_key`.
pub fn sign_snapshot(secret_key: &[u8], snapshot_bytes: &[u8]) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret_key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(snapshot_bytes);
    let bytes = mac.finalize().into_bytes();
    format!("{HMAC_PREFIX}{}", hex::encode(bytes))
}

/// Constant-time verification of a `"hmac-sha256:<64-lowercase-hex>"` tag against `snapshot_bytes`.
pub fn verify_snapshot(secret_key: &[u8], snapshot_bytes: &[u8], tag: &str) -> bool {
    let Some(hex_part) = tag.strip_prefix(HMAC_PREFIX) else {
        return false;
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return false;
    }
    let Ok(expected_bytes) = hex::decode(hex_part) else {
        return false;
    };
    if expected_bytes.len() != 32 {
        return false;
    }
    let mut mac =
        HmacSha256::new_from_slice(secret_key).expect("HMAC-SHA256 accepts keys of any length");
    mac.update(snapshot_bytes);
    mac.verify_slice(&expected_bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip_and_tamper_rejection() {
        let key = b"super-secret-brain-key";
        let payload = b"TINE\x00\x02payload-bytes";

        let tag = sign_snapshot(key, payload);
        assert!(tag.starts_with(HMAC_PREFIX));
        assert_eq!(tag.len(), HMAC_PREFIX.len() + 64);
        assert!(verify_snapshot(key, payload, &tag));

        // Tampered payload
        let mut tampered = payload.to_vec();
        tampered[0] ^= 0x01;
        assert!(!verify_snapshot(key, &tampered, &tag));

        // Wrong key
        assert!(!verify_snapshot(b"other-key", payload, &tag));

        // Malformed tags
        assert!(!verify_snapshot(key, payload, "sha256:00"));
        assert!(!verify_snapshot(key, payload, "hmac-sha256:short"));
        assert!(!verify_snapshot(key, payload, &tag.to_uppercase()));
        let mut flipped_tag = tag.clone();
        let last = flipped_tag.pop().unwrap();
        flipped_tag.push(if last == '0' { '1' } else { '0' });
        assert!(!verify_snapshot(key, payload, &flipped_tag));
    }
}
